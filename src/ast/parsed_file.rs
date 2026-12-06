//! CFG preparation, shared body facts, and summary extraction.

use super::preparation::Preparation;
use super::source::ParsedSource;
use crate::auth_analysis;
use crate::cfg::{Cfg, FileCfg, FuncSummaries, build_cfg_with_project_scope, export_summaries};
use crate::cfg_analysis;
use crate::commands::scan::Diag;
use crate::errors::NyxResult;
use crate::labels::{LangAnalysisRules, build_lang_rules};
use crate::summary::ssa_summary::SsaFuncSummary;
use crate::summary::{FuncSummary, GlobalSummaries};
use crate::symbol::Lang;
use crate::utils::Config;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

/// Level 2: adds CFG graph, summaries, lang rules on top of ParsedSource.
pub(super) struct ParsedFile<'a> {
    pub(super) source: ParsedSource<'a>,
    pub(super) file_cfg: std::sync::Arc<FileCfg>,
    pub(super) lang_rules: LangAnalysisRules,
    pub(super) has_lang_rules: bool,
    /// Per-body SSA + const-prop + type-fact cache, lazily populated on first
    /// request and indexed by `BodyId.0`.  Was being recomputed 2-3× per body
    /// across `run_cfg_analyses_with_lowered` (cfg analyses + state analyses)
    /// and `run_auth_analyses` (`collect_file_var_types`); on the gin profile
    /// `build_body_const_facts` accounted for 13.6% of wall-clock and a
    /// single-pass cache collapses that to ~4.5%.
    pub(super) body_const_facts_cache: OnceCell<Vec<Option<cfg_analysis::BodyConstFacts>>>,
}

impl<'a> ParsedFile<'a> {
    pub(super) fn try_prepare(
        bytes: &'a [u8],
        path: &'a Path,
        cfg: &Config,
        scan_root: Option<&Path>,
        preparation: Preparation<'_>,
    ) -> NyxResult<Option<Self>> {
        if let Some(parsed) = preparation.load(bytes, path, scan_root) {
            return Ok(Some(parsed));
        }
        Ok(ParsedSource::try_new(bytes, path, scan_root)?
            .map(|source| Self::from_source(source, cfg)))
    }

    pub(super) fn from_source(source: ParsedSource<'a>, cfg: &Config) -> Self {
        let (file_cfg, lang_rules, has_lang_rules) = Self::build_file_cfg(&source, cfg);
        Self {
            source,
            file_cfg: std::sync::Arc::new(file_cfg),
            lang_rules,
            has_lang_rules,
            body_const_facts_cache: OnceCell::new(),
        }
    }

    /// Build CFG + lang rules from a parsed source.
    pub(super) fn build_file_cfg(
        source: &ParsedSource<'_>,
        cfg: &Config,
    ) -> (FileCfg, LangAnalysisRules, bool) {
        let mut lang_rules = build_lang_rules(cfg, source.lang_slug);
        // Single-file scans rarely have a nearby package.json, so the
        // project-level `FrameworkContext` misses frameworks the file
        // obviously imports. Augment the per-file rule set with any
        // framework-conditional rules keyed off in-file import specifiers
        // (e.g. `import fastify from 'fastify'`). Idempotent, skips
        // frameworks already active from the manifest pass.
        let in_file_fws =
            crate::utils::project::detect_in_file_frameworks(source.bytes, source.lang_slug);
        let missing: Vec<_> = in_file_fws
            .into_iter()
            .filter(|fw| !lang_rules.frameworks.contains(fw))
            .collect();
        if !missing.is_empty() {
            let aug_ctx = crate::utils::project::FrameworkContext {
                frameworks: missing.clone(),
                inspected_langs: std::collections::HashSet::new(),
            };
            lang_rules
                .extra_labels
                .extend(crate::labels::framework_rules_for_lang_pub(
                    source.lang_slug,
                    &aug_ctx,
                ));
            lang_rules.frameworks.extend(missing);
        }
        let has_lang_rules = !lang_rules.extra_labels.is_empty()
            || !lang_rules.terminators.is_empty()
            || !lang_rules.event_handlers.is_empty()
            || !lang_rules.frameworks.is_empty();
        let rules_ref = if has_lang_rules {
            Some(&lang_rules)
        } else {
            None
        };
        let decorator_metadata = matches!(source.lang_slug, "typescript" | "tsx")
            && cfg
                .module_graph
                .as_ref()
                .is_some_and(|graph| graph.emits_decorator_metadata(source.path));
        let _decorator_metadata = crate::cfg::DecoratorMetadataScope::enter(decorator_metadata);
        #[cfg(not(feature = "dynamic"))]
        let _flask_registrations = crate::cfg::FlaskRegistrationScope::enter(
            cfg.flask_registrations.as_deref(),
            source.path,
        );
        let _http_request_scope =
            crate::cfg::JsHttpRequestScope::enter(cfg.js_http_contracts.as_deref(), source.path);
        // Included files inherit their caller's traits. An external crate or Cargo
        // dependency can also shadow the standard library in a child module.
        let standard_map_scope = source.lang_slug == "rust"
            && cfg
                .rust_include_paths
                .as_ref()
                .is_some_and(|paths| !paths.contains(source.path))
            && cfg
                .rust_crate_scopes
                .as_ref()
                .is_none_or(|scopes| scopes.standard_map_scope(source.path));
        let mut file_cfg = build_cfg_with_project_scope(
            &source.tree,
            source.bytes,
            source.lang_slug,
            &source.file_path_str,
            rules_ref,
            cfg.go_mongo_packages.as_deref(),
            crate::cfg::RustProjectScope {
                standard_maps: standard_map_scope,
                standard_vectors: standard_map_scope
                    && cfg
                        .rust_crate_scopes
                        .as_ref()
                        .is_none_or(|scopes| scopes.standard_vector_scope(source.path)),
            },
        );

        if source.lang_slug == "cpp"
            && let Some(defaults) = &cfg.cpp_variadic_defaults
        {
            defaults.apply(source.path, source.bytes, &mut file_cfg);
        }

        // Phase 04: when the scan paths produced a project ModuleGraph,
        // resolve this file's imports against it and stash both on the
        // FileCfg (for local consumers) and on the global per-file
        // ImportTable (for cross-file lookups in phases 05/09/10). The
        // wiring is no-op for non-JS/TS files and for direct callers of
        // `analyse_file_fused` that pass a `Config` without a resolver
        // (e.g. unit tests).
        if let Some(graph) = cfg.module_graph.as_deref() {
            let bindings = crate::resolve::extract_resolved_imports(
                &source.tree,
                source.bytes,
                source.path,
                graph,
                source.lang_slug,
            );
            if !bindings.is_empty() {
                #[cfg(not(feature = "dynamic"))]
                if matches!(source.lang_slug, "typescript" | "tsx")
                    && bindings.iter().any(|b| {
                        matches!(
                            b.source_module.as_str(),
                            "@nestjs/typeorm" | "@nestjs/common"
                        )
                    })
                {
                    crate::cfg::ts_repository::mark(
                        &mut file_cfg.bodies,
                        &source.tree,
                        source.lang_slug,
                        source.bytes,
                        &bindings,
                        graph.emits_provider_metadata(source.path),
                    );
                }
                graph.record_imports_for_file(source.path.to_path_buf(), bindings.clone());
                file_cfg.resolved_imports = bindings;
            }
        }

        (file_cfg, lang_rules, has_lang_rules)
    }

    /// Per-body const-fact cache, computed once on first request and shared
    /// across every per-body iteration in this file's analysis.  Indexed by
    /// `BodyId.0` so callers can look up by body identity.
    fn body_const_facts_all(&self) -> &[Option<cfg_analysis::BodyConstFacts>] {
        self.body_const_facts_cache.get_or_init(|| {
            let lang = Lang::from_slug(self.source.lang_slug).unwrap_or(Lang::Rust);
            self.file_cfg
                .bodies
                .iter()
                .map(|b| cfg_analysis::build_body_const_facts(b, lang))
                .collect()
        })
    }

    /// Look up the cached const facts for a specific body.
    pub(super) fn body_const_facts(
        &self,
        body: &crate::cfg::BodyCfg,
    ) -> Option<&cfg_analysis::BodyConstFacts> {
        let all = self.body_const_facts_all();
        all.get(body.meta.id.0 as usize).and_then(|f| f.as_ref())
    }

    /// The top-level body's CFG graph (for backward-compatible access).
    pub(super) fn cfg_graph(&self) -> &Cfg {
        &self.file_cfg.toplevel().graph
    }

    /// The top-level body's entry node.
    #[allow(dead_code)]
    pub(super) fn local_summaries(&self) -> &FuncSummaries {
        &self.file_cfg.summaries
    }

    pub(super) fn rules_ref(&self) -> Option<&LangAnalysisRules> {
        if self.has_lang_rules {
            Some(&self.lang_rules)
        } else {
            None
        }
    }

    pub(super) fn export_summaries_with_root(&self, scan_root: Option<&Path>) -> Vec<FuncSummary> {
        let mut out = export_summaries(
            self.local_summaries(),
            &self.source.file_path_str,
            self.source.lang_slug,
        );

        // every
        // `FuncSummary` exported from this file carries a copy of the
        // file's `hierarchy_edges` so the inheritance / impl /
        // implements relationships persist through SQLite round-trips
        // and re-merge into `crate::callgraph::TypeHierarchyIndex` at
        // call-graph build time.  Cheap (one clone per summary) and
        // strictly additive, `merge_summaries` deduplicates downstream.
        if !self.file_cfg.hierarchy_edges.is_empty() {
            let edges = self.file_cfg.hierarchy_edges.clone();
            for s in &mut out {
                s.hierarchy_edges = edges.clone();
            }
        }

        // Phase 10 — annotate entry-point summaries.  Match each
        // summary's body span (looked up via `FuncSummaries` keyed on
        // `FuncKey`) against the per-file `entry_kinds` table so the
        // tag survives SQLite round-trips and cross-file consumption.
        if !self.file_cfg.entry_kinds.is_empty() {
            // Build a (name, container, disambig) → span lookup from
            // the file's bodies so we can associate each exported
            // FuncSummary with its body span.
            let mut by_identity: std::collections::HashMap<
                (String, String, Option<u32>),
                (usize, usize),
            > = std::collections::HashMap::new();
            for body in self.file_cfg.function_bodies() {
                if let Some(key) = &body.meta.func_key {
                    by_identity.insert(
                        (key.name.clone(), key.container.clone(), key.disambig),
                        body.meta.span,
                    );
                }
            }
            for s in &mut out {
                let id = (s.name.clone(), s.container.clone(), s.disambig);
                if let Some(span) = by_identity.get(&id) {
                    s.entry_kind = self.file_cfg.entry_kinds.get(span).cloned();
                }
            }
        }

        // C / C++: what each function does to the memory its pointer
        // parameters hold, so a caller in another file can tell a release or
        // a read from a hand-off the callee ignores.
        if matches!(self.source.lang_slug, "c" | "cpp") {
            let lang = Lang::from_slug(self.source.lang_slug).unwrap_or(Lang::C);
            let mut by_identity: HashMap<(&str, &str, Option<u32>), &crate::cfg::BodyCfg> =
                HashMap::new();
            for body in self.file_cfg.function_bodies() {
                if let Some(key) = &body.meta.func_key {
                    by_identity.insert((&key.name, &key.container, key.disambig), body);
                }
            }
            for s in &mut out {
                if let Some(body) =
                    by_identity.get(&(s.name.as_str(), s.container.as_str(), s.disambig))
                {
                    s.param_lifetimes = crate::state::lifetime::summarise_body(
                        body,
                        lang,
                        self.source.tree.root_node(),
                    );
                }
            }
        }

        #[cfg(not(feature = "dynamic"))]
        // Whether each function reads attacker input, and the calls made with
        // a value by those that do and by top-level code, so pass 2 can
        // account for the callers of a helper in another file
        // (`cfg_analysis::annotate_summaries`).
        cfg_analysis::annotate_summaries(
            &self.file_cfg.bodies,
            &self.file_cfg.entry_kinds,
            &self.source.tree,
            self.source.bytes,
            &mut out,
        );

        // Rust-specific enrichment: derive the crate-relative module path for
        // this file and parse every top-level `use` declaration into an alias
        // map. The information lets the call graph resolve same-name functions
        // across modules and is cheap enough to compute once per file and
        // duplicate across the file's summaries. Non-Rust files skip all of
        // this and keep the new fields at `None`.
        if self.source.lang_slug == "rust" && !out.is_empty() {
            let module_path = crate::rust_resolve::derive_module_path(self.source.path, scan_root);
            let use_map =
                crate::rust_resolve::parse_rust_use_map(self.source.bytes, &self.source.tree);

            let aliases = if use_map.aliases.is_empty() {
                None
            } else {
                Some(use_map.aliases)
            };
            let wildcards = if use_map.wildcards.is_empty() {
                None
            } else {
                Some(use_map.wildcards)
            };

            for s in &mut out {
                s.module_path = module_path.clone();
                s.rust_use_map = aliases.clone();
                s.rust_wildcards = wildcards.clone();
            }
        }

        out
    }

    /// Extract SSA function summaries for all functions in this file.
    /// Extract SSA summaries and eligible callee bodies in a single lowering pass.
    ///
    /// Returns two vectors keyed by canonical [`crate::symbol::FuncKey`].
    /// The `FuncKey` identity preserves `(lang, namespace, container, name,
    /// arity, disambig, kind)`, so two same-name definitions in this file
    /// (e.g. a free `process` and a `Worker::process`, or overloads with
    /// different arities) land on distinct entries instead of the later one
    /// shadowing the earlier one.
    pub(super) fn extract_ssa_artifacts(
        &self,
        global_summaries: Option<&GlobalSummaries>,
        scan_root: Option<&Path>,
        module_graph: Option<&crate::resolve::ModuleGraph>,
    ) -> (
        Vec<(crate::symbol::FuncKey, SsaFuncSummary)>,
        Vec<(
            crate::symbol::FuncKey,
            crate::taint::ssa_transfer::CalleeSsaBody,
        )>,
    ) {
        let caller_lang = Lang::from_slug(self.source.lang_slug).unwrap_or(Lang::Rust);
        let scan_root_str = scan_root.map(|p| p.to_string_lossy());
        let (namespace, package_prefix_len) = crate::symbol::namespace_with_path_offset(
            &self.source.file_path_str,
            scan_root_str.as_deref(),
            module_graph,
        );

        // Use the FileCfg path (same one `analyse_file` uses at taint time) so
        // the SSA summaries stored cross-file match exactly what pass 2 will
        // resolve against, no NodeIndex-space or entry-detection drift.
        let locator = crate::summary::SinkSiteLocator {
            tree: &self.source.tree,
            bytes: self.source.bytes,
            file_rel: &namespace,
            package_prefix_len: if cfg!(feature = "dynamic") {
                0
            } else {
                package_prefix_len
            },
        };
        let (summaries, bodies) = crate::taint::extract_ssa_artifacts_from_file_cfg(
            &self.file_cfg,
            caller_lang,
            &namespace,
            self.local_summaries(),
            global_summaries,
            Some(&locator),
            scan_root_str.as_deref(),
            module_graph,
        );

        (summaries.into_iter().collect(), bodies)
    }

    /// Lower every function body in this file to SSA once so fused analysis
    /// can use the same result for taint and callee-body export.
    ///
    /// # Locator policy
    ///
    /// Attaches a [`crate::summary::SinkSiteLocator`] so intra-file
    /// summaries record concrete sink coordinates and a `from_chain` flag
    /// distinguishing chain-hop markers from this body's own locator span.
    /// Pass-2 emission then gates promotion into `Finding.primary_location`
    /// on `from_chain || file_rel != caller_namespace`, see
    /// [`crate::taint::ssa_transfer::should_promote_sink_site`].
    ///
    /// Same-file single-hop helpers continue to surface the flow finding
    /// at the call site (their site is `from_chain=false` and lives in the
    /// caller's namespace, gate fails).  Multi-hop chains promote because
    /// `summary_extract` flips `from_chain=true` on every site that came
    /// via `event.primary_sink_site`, the callee already pierced through
    /// at least one summary boundary to record the deepest coordinates.
    /// Cross-file callees promote because `file_rel` differs.  This
    /// preserves the closure-capture / lambda / helper-with-internal-sink
    /// fixture shape (two findings: deep + call-site) while gaining
    /// deep-line attribution on multi-hop chains that have no per-frame
    /// intermediate finding to dedup with.  See "Multi-hop intra-file
    /// sink attribution gap" in deferred.md for the design tradeoff.
    pub(super) fn lower_ssa_for_fused(
        &self,
        global_summaries: Option<&GlobalSummaries>,
        scan_root: Option<&Path>,
        module_graph: Option<&crate::resolve::ModuleGraph>,
    ) -> (
        std::collections::HashMap<
            crate::symbol::FuncKey,
            crate::summary::ssa_summary::SsaFuncSummary,
        >,
        std::collections::HashMap<
            crate::symbol::FuncKey,
            crate::taint::ssa_transfer::CalleeSsaBody,
        >,
    ) {
        let caller_lang = Lang::from_slug(self.source.lang_slug).unwrap_or(Lang::Rust);
        let scan_root_str = scan_root.map(|p| p.to_string_lossy());
        let (namespace, package_prefix_len) = crate::symbol::namespace_with_path_offset(
            &self.source.file_path_str,
            scan_root_str.as_deref(),
            module_graph,
        );
        let locator = crate::summary::SinkSiteLocator {
            tree: &self.source.tree,
            bytes: self.source.bytes,
            file_rel: &namespace,
            package_prefix_len: if cfg!(feature = "dynamic") {
                0
            } else {
                package_prefix_len
            },
        };
        crate::taint::lower_all_functions_from_bodies(
            &self.file_cfg,
            caller_lang,
            &namespace,
            self.local_summaries(),
            global_summaries,
            Some(&locator),
            scan_root_str.as_deref(),
            module_graph,
        )
    }

    /// Per-file facts for cross-file Python router dependency resolution.
    pub(super) fn router_facts(
        &self,
    ) -> Option<(String, auth_analysis::router_facts::PerFileRouterFacts)> {
        if self.source.lang_slug != "python" {
            return None;
        }
        let module_id = auth_analysis::router_facts::module_id_for_storage(self.source.path)?;
        let facts = auth_analysis::router_facts::extract_router_facts_for_python(
            &self.source.tree,
            self.source.bytes,
        );
        Some((module_id, facts))
    }

    /// Map local imports to canonical function keys for cross-file resolution.
    pub(super) fn cross_package_imports(
        &self,
        scan_root: Option<&Path>,
        module_graph: Option<&crate::resolve::ModuleGraph>,
    ) -> Option<(String, Arc<HashMap<String, crate::symbol::FuncKey>>)> {
        if self.file_cfg.resolved_imports.is_empty() {
            return None;
        }
        let scan_root_str = scan_root.map(|p| p.to_string_lossy());
        let namespace = crate::symbol::namespace_with_package(
            &self.source.file_path_str,
            scan_root_str.as_deref(),
            module_graph,
        );
        let caller_lang = Lang::from_slug(self.source.lang_slug).unwrap_or(Lang::Rust);
        let imports = crate::taint::build_cross_package_func_keys(
            &self.file_cfg.resolved_imports,
            scan_root_str.as_deref(),
            module_graph,
            caller_lang,
        );
        if imports.is_empty() {
            None
        } else {
            Some((namespace, Arc::new(imports)))
        }
    }

    /// Run AST-backed authorization analyses that do not require CFG construction.
    pub(super) fn run_auth_analyses(
        &self,
        cfg: &Config,
        global_summaries: Option<&GlobalSummaries>,
        scan_root: Option<&Path>,
    ) -> Vec<Diag> {
        if !self.source.reports_auth_findings(cfg) {
            return Vec::new();
        }
        // Harvest SSA-derived variable types across every body in the
        // file so `run_auth_analysis` can refine sink classification by
        // receiver type (e.g. `HttpClient::send` → `OutboundNetwork`,
        // `HashMap::new`-bound var → `InMemoryLocal`).
        let var_types = self.collect_file_var_types();
        auth_analysis::run_auth_analysis(
            &self.source.tree,
            self.source.bytes,
            self.source.lang_slug,
            self.source.path,
            cfg,
            var_types.as_ref(),
            global_summaries,
            scan_root,
        )
    }

    /// Build a per-file `var_name → TypeKind` map from SSA + type facts.
    /// Conflicting non-`Unknown` types across bodies drop the entry ,
    /// absence is safe because the auth sink gate falls back to
    /// syntactic heuristics. Returns `None` when no body produces a
    /// typed variable.
    pub(super) fn collect_file_var_types(&self) -> Option<auth_analysis::VarTypes> {
        let mut merged: std::collections::HashMap<String, crate::ssa::type_facts::TypeKind> =
            std::collections::HashMap::new();
        let mut dropped: std::collections::HashSet<String> = std::collections::HashSet::new();
        for body in &self.file_cfg.bodies {
            let Some(facts) = self.body_const_facts(body) else {
                continue;
            };
            for (idx, def) in facts.ssa.value_defs.iter().enumerate() {
                let Some(name) = def.var_name.as_ref() else {
                    continue;
                };
                let Some(ty) = facts.type_facts.get_type(crate::ssa::SsaValue(idx as u32)) else {
                    continue;
                };
                if matches!(ty, crate::ssa::type_facts::TypeKind::Unknown) {
                    continue;
                }
                if dropped.contains(name) {
                    continue;
                }
                match merged.get(name) {
                    Some(existing) if existing == ty => {}
                    Some(_) => {
                        merged.remove(name);
                        dropped.insert(name.clone());
                    }
                    None => {
                        merged.insert(name.clone(), ty.clone());
                    }
                }
            }
        }
        if merged.is_empty() {
            None
        } else {
            Some(merged)
        }
    }
}
