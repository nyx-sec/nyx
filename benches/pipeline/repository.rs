use criterion::{BatchSize, Criterion};
use nyx_scanner::callgraph::{self, FileReachMap};
use nyx_scanner::chain::{ChainSearchConfig, find_chains_with_reach, findings_to_edges_with_reach};
use nyx_scanner::resolve::build_module_graph;
use nyx_scanner::summary::GlobalSummaries;
use nyx_scanner::surface::build::{SurfaceBuildInputs, build_surface_map};
use nyx_scanner::utils::config::AnalysisMode;
use nyx_scanner::utils::{Config, detect_frameworks};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::Subscriber;
use tracing::span::{Attributes, Id};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;

// Measure the scanner's existing repository-wide spans. The surrounding scan
// provides the normal inputs and execution order, including SCC refinement.
struct PhaseTimer(Arc<Mutex<Option<Duration>>>);

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for PhaseTimer {
    fn on_new_span(&self, _: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        ctx.span(id)
            .unwrap()
            .extensions_mut()
            .insert(Instant::now());
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let span = ctx.span(&id).unwrap();
        let elapsed = span.extensions().get::<Instant>().unwrap().elapsed();
        *self.0.lock().unwrap() = Some(elapsed);
    }
}

fn scan_phase(name: &'static str, iterations: u64, root: &Path, cfg: &Config) -> Duration {
    let elapsed = Arc::new(Mutex::new(None));
    let timer = PhaseTimer(Arc::clone(&elapsed))
        .with_filter(filter_fn(move |m| m.is_span() && m.name() == name));
    tracing::subscriber::with_default(tracing_subscriber::registry().with(timer), || {
        let mut total = Duration::ZERO;
        for _ in 0..iterations {
            nyx_scanner::scan_no_index(root, cfg).expect("full scan");
            total += elapsed.lock().unwrap().take().expect("missing scan phase");
        }
        total
    })
}

fn discover(root: &Path, cfg: &Config) -> Vec<PathBuf> {
    let (batches, walker) = nyx_scanner::walk::spawn_file_walker(root, cfg);
    let paths = batches.into_iter().flatten().collect();
    walker.join().expect("file walker");
    paths
}

fn fixture_project() -> tempfile::TempDir {
    let project = tempfile::tempdir().expect("temporary project");
    let root = project.path();
    for entry in std::fs::read_dir("benches/fixtures").expect("scan fixtures") {
        let entry = entry.expect("fixture");
        std::fs::copy(entry.path(), root.join(entry.file_name())).expect("copy fixture");
    }
    // The scanner's static chain-composition integration fixture.
    std::fs::copy(
        "tests/dynamic_fixtures/chain_composer/python/flask_eval/app.py",
        root.join("app.py"),
    )
    .expect("copy Flask fixture");
    // A route and local import connect the checked-in JS module to a project
    // entry point. The manifest exercises framework and package discovery.
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"bench-app","dependencies":{"express":"4"}}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("routes.js"),
        r#"const express = require("express");
const { safeRender } = require("./sample.js");
const app = express();
app.get("/preview", function preview(req, res) { safeRender(); res.send("ready"); });
"#,
    )
    .unwrap();
    project
}

pub(super) fn bench(c: &mut Criterion) {
    let project = fixture_project();
    let root = project.path().canonicalize().expect("project root");
    let roots = std::slice::from_ref(&root);
    let mut cfg = Config::default();
    cfg.scanner.mode = AnalysisMode::Full;
    let mut group = c.benchmark_group("Phase");

    group.bench_function("File discovery", |b| b.iter(|| discover(&root, &cfg)));
    group.bench_function("Framework and module discovery", |b| {
        b.iter(|| (detect_frameworks(&root), build_module_graph(roots)))
    });

    for (label, span) in [
        ("Pass 1 fused analysis and merge", "pass1_fused"),
        ("Pass 2 scheduling and refinement", "pass2_analysis"),
    ] {
        group.bench_function(label, |b| {
            b.iter_custom(|iterations| scan_phase(span, iterations, &root, &cfg))
        });
    }

    cfg.framework_ctx = Some(detect_frameworks(&root));
    cfg.module_graph = Some(Arc::new(build_module_graph(roots)));
    let mut paths = discover(&root, &cfg);
    paths.sort();
    let root_name = root.to_string_lossy();
    let mut global = GlobalSummaries::new();
    for path in &paths {
        let bytes = std::fs::read(path).expect("fixture bytes");
        let result = nyx_scanner::ast::analyse_file_fused(&bytes, path, &cfg, None, Some(&root))
            .expect("fixture analysis");
        for summary in result.summaries {
            let key = summary.func_key_with_resolver(Some(&root_name), cfg.module_graph.as_deref());
            global.insert(key, summary);
        }
        // Surface probes use SSA receiver types to classify method calls.
        for (key, ssa) in result.ssa_summaries {
            global.insert_ssa(key, ssa);
        }
    }
    assert!(global.ssa_len() > 0, "fixture needs SSA summaries");
    global.install_hierarchy();
    group.bench_function("Call graph construction", |b| {
        b.iter(|| callgraph::build_call_graph(&global, &[]))
    });
    let graph = callgraph::build_call_graph(&global, &[]);
    assert!(graph.graph.edge_count() > 0, "fixture needs call edges");
    group.bench_function("Strongly connected components and file scheduling", |b| {
        b.iter(|| {
            let analysis = callgraph::analyse(&graph);
            callgraph::scc_file_batches_with_metadata(&graph, &analysis, &paths, &root)
        })
    });

    let inputs = SurfaceBuildInputs {
        files: &paths,
        scan_root: Some(&root),
        global_summaries: &global,
        call_graph: &graph,
        config: &cfg,
    };
    group.bench_function("Surface map construction", |b| {
        b.iter(|| build_surface_map(&inputs))
    });

    // Start ranking with findings in the scanner's canonical location order.
    cfg.output.attack_surface_ranking = false;
    let (mut findings, surface) =
        nyx_scanner::scan_no_index_with_surface_map(&root, &cfg).expect("fixture findings");
    assert!(!findings.is_empty(), "fixture needs findings");
    assert!(!surface.nodes.is_empty(), "fixture needs a surface map");
    let reach = FileReachMap::build(&graph).with_scan_root(Some(&root));
    for finding in &mut findings {
        finding.exposure = None;
        finding.labels.retain(|(key, _)| key != "Exposure");
        finding.stable_hash = nyx_scanner::commands::scan::compute_stable_hash(finding);
    }
    group.bench_function("Finding exposure and ranking", |b| {
        b.iter_batched_ref(
            || findings.clone(),
            |diags| {
                nyx_scanner::surface::exposure::annotate_exposure(
                    diags,
                    &surface,
                    Some(&reach),
                    Some(&root),
                );
                nyx_scanner::rank::rank_diags(diags);
            },
            BatchSize::LargeInput,
        )
    });
    nyx_scanner::surface::exposure::annotate_exposure(
        &mut findings,
        &surface,
        Some(&reach),
        Some(&root),
    );
    nyx_scanner::rank::rank_diags(&mut findings);
    let compose = || {
        let edges = findings_to_edges_with_reach(&findings, &surface, Some(&reach));
        find_chains_with_reach(
            &edges,
            &surface,
            ChainSearchConfig {
                max_depth: cfg.chain.max_depth,
                min_score: cfg.chain.min_score,
            },
            Some(&reach),
        )
    };
    let chains = compose();
    assert!(!chains.is_empty(), "chain fixture needs a composed chain");
    group.bench_function("Static finding chain composition", |b| b.iter(compose));
    group.bench_function("JSON findings output", |b| {
        b.iter(|| {
            let report = nyx_scanner::output::json::build_findings_json(&findings, &chains, None);
            serde_json::to_string(&report).expect("JSON output")
        })
    });
}
