use criterion::{BatchSize, Criterion};
use nyx_scanner::ast::benchmark;
use nyx_scanner::auth_analysis;
use nyx_scanner::cfg::BodyCfg;
use nyx_scanner::pointer;
use nyx_scanner::ssa::{self, SsaBody};
use nyx_scanner::state::symbol::SymbolInterner;
use nyx_scanner::utils::Config;
use std::collections::HashSet;
use std::hint::black_box;
use std::path::Path;
use std::time::Duration;
use tree_sitter::Parser;

const GO_MODULE: &str = "benches/perf_fixtures/large_go_module.go";

fn bench_interval(c: &mut Criterion, name: &str, measure: impl Fn() -> Duration) {
    c.bench_function(name, |b| {
        b.iter_custom(|iterations| (0..iterations).map(|_| measure()).sum());
    });
}

pub(super) fn bench(c: &mut Criterion) {
    let path = Path::new(GO_MODULE);
    let bytes = std::fs::read(path).expect("read Go module");
    let mut cfg = Config::default();
    cfg.scanner.enable_state_analysis = false;
    bench_interval(c, "Phase/AST parsing", || benchmark::parse(&bytes, path));
    bench_interval(c, "Phase/CFG construction", || {
        benchmark::build_cfg(&bytes, path, &cfg)
    });
    bench_interval(c, "Phase/AST rule queries", || {
        benchmark::ast_queries(&bytes, path, &cfg)
    });
    // The taint interval starts with CFG and SSA artifacts ready. Suppression
    // then reconciles AST matches with the findings from those checks.
    let flow_path = Path::new("benches/perf_fixtures/taint_branch_stress.go");
    let flow_bytes = std::fs::read(flow_path).expect("read Go dataflow fixture");
    for (name, stage) in [
        ("Phase/Taint and CFG checks", 2),
        ("Phase/AST finding suppression", 5),
    ] {
        bench_interval(c, name, || {
            let (stages, _) = benchmark::fused_stages(&flow_bytes, flow_path, &cfg, None, None)
                .expect("measure Go analysis stages");
            stages[stage]
        });
    }

    let (file_cfg, lang) = nyx_scanner::ast::build_cfg_for_file(path, &cfg)
        .expect("build Go CFG")
        .expect("Go is supported");
    let bodies = file_cfg.function_bodies();
    assert!(!bodies.is_empty());
    let lower = |body: &BodyCfg| {
        ssa::lower_to_ssa_with_params(
            &body.graph,
            body.entry,
            body.meta.name.as_deref(),
            false,
            &body.meta.params,
        )
        .expect("lower Go function")
    };
    c.bench_function("Phase/SSA lowering", |b| {
        b.iter(|| {
            for body in bodies {
                black_box(lower(body));
            }
        });
    });

    let lowered: Vec<SsaBody> = bodies.iter().map(lower).collect();
    c.bench_function("Phase/SSA optimization", |b| {
        b.iter_batched_ref(
            || lowered.clone(),
            |copies| {
                for (ssa, body) in copies.iter_mut().zip(bodies) {
                    black_box(ssa::optimize_ssa_with_param_types(
                        ssa,
                        &body.graph,
                        Some(lang),
                        &body.meta.param_types,
                    ));
                }
            },
            BatchSize::PerIteration,
        );
    });

    let mut optimized = lowered.clone();
    for (ssa, body) in optimized.iter_mut().zip(bodies) {
        ssa::optimize_ssa_with_param_types(ssa, &body.graph, Some(lang), &body.meta.param_types);
    }
    c.bench_function("Phase/Field-sensitive pointer analysis", |b| {
        b.iter(|| {
            for (ssa, body) in optimized.iter().zip(bodies) {
                let facts = pointer::analyse_body(ssa, body.meta.id);
                black_box(pointer::extract_field_points_to(ssa, &facts));
            }
        });
    });

    // Production folds dead branches before probing each function's summary.
    let prepared: Vec<_> = lowered
        .into_iter()
        .zip(bodies)
        .map(|(mut ssa, body)| {
            let constants = ssa::const_prop::const_propagate(&ssa);
            ssa::const_prop::fold_constant_branches(&mut ssa, &body.graph, &constants.values);
            (ssa, body, SymbolInterner::from_cfg(&body.graph))
        })
        .collect();
    c.bench_function("Phase/Function summary extraction", |b| {
        b.iter(|| {
            for (ssa, body, interner) in &prepared {
                black_box(nyx_scanner::taint::ssa_transfer::extract_ssa_func_summary(
                    ssa,
                    &body.graph,
                    &file_cfg.summaries,
                    None,
                    lang,
                    GO_MODULE,
                    interner,
                    body.meta.param_count,
                    None,
                    None,
                    Some(&body.meta.params),
                    Some(&body.meta.param_destructured_fields),
                    Some(&body.meta.param_types),
                ));
            }
        });
    });

    // Include a route with middleware and a handler that reads a project.
    // The large module supplies the other methods traversed by extraction.
    let mut routes = bytes;
    routes.extend_from_slice(
        br#"
func registerProjects(router *gin.Engine) {
    router.GET("/projects/:projectID", requireLogin, showProject)
}
func showProject(c *gin.Context) {
    projectService.Find(c.Param("projectID"))
}
"#,
    );
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .expect("load Go grammar");
    let tree = parser.parse(&routes, None).expect("parse Go routes");
    let rules = auth_analysis::config::build_auth_rules(&cfg, "go");
    let extract = || {
        auth_analysis::extract::extract_authorization_model(
            "go", None, &tree, &routes, path, &rules, None,
        )
    };
    let model = extract();
    assert!(!model.routes.is_empty() && !model.units.is_empty());
    c.bench_function("Phase/Authorization model extraction", |b| {
        b.iter(extract);
    });
    c.bench_function("Phase/Authorization checks", |b| {
        b.iter_batched(
            || model.clone(),
            |model| {
                auth_analysis::run_auth_analysis_with_model(
                    model, &tree, "go", path, &rules, None, None, None,
                )
            },
            BatchSize::PerIteration,
        );
    });

    let path = Path::new("benches/fixtures/state_bench.c");
    let bytes = std::fs::read(path).expect("read C resource lifecycle fixture");
    let (file_cfg, lang) = nyx_scanner::ast::build_cfg_for_file(path, &cfg)
        .expect("build C CFG")
        .expect("C is supported");
    let safe_spans = HashSet::new();
    let bodies = file_cfg.function_bodies();
    assert!(!bodies.is_empty());
    c.bench_function("Phase/State analysis", |b| {
        b.iter(|| {
            for body in bodies {
                black_box(nyx_scanner::state::run_state_analysis(
                    &body.graph,
                    body.entry,
                    lang,
                    &bytes,
                    &file_cfg.summaries,
                    None,
                    true,
                    &[],
                    &body.meta.auth_decorators,
                    &safe_spans,
                    None,
                    None,
                    None,
                ));
            }
        });
    });
}
