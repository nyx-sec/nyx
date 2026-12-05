//! Analysis-engine options: stable, serializable toggles that control which
//! analysis passes run inside the scanner.
//!
//! These are the release-grade knobs that used to live as ad-hoc `NYX_*`
//! environment variables (`NYX_CONSTRAINT`, `NYX_ABSTRACT_INTERP`, `NYX_SYMEX`,
//! `NYX_CROSS_FILE_SYMEX`, `NYX_SYMEX_INTERPROC`, `NYX_CONTEXT_SENSITIVE`,
//! `NYX_PARSE_TIMEOUT_MS`, `NYX_SMT`, `NYX_ENV_SOURCES`).  They are now a single struct loaded
//! from the `[analysis.engine]` section of `nyx.conf` and overridable by CLI
//! flags.
//!
//! Engine code calls [`current`] to read the active options.  Before a scan
//! begins, the CLI entry point installs a resolved [`AnalysisOptions`] via
//! [`install`].  Library consumers that never call `install` get
//! [`AnalysisOptions::default`], which is the documented release default.
//!
//! The legacy `NYX_*` variables still read **only** when no runtime has been
//! installed and serve as a last-resort override for library users; running
//! the `nyx` binary always goes through the configured runtime.

use serde::{Deserialize, Serialize};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};

/// Default parse timeout (milliseconds).  See [`AnalysisOptions::parse_timeout_ms`].
pub const DEFAULT_PARSE_TIMEOUT_MS: u64 = 10_000;

/// Default upper bound on the number of taint origins tracked per lattice
/// value.  Raised from the historical `4` to `32` so realistic codebases
/// with wide joins (many param sources, deep helper chains) no longer
/// silently drop origin attribution.  Tunable via
/// [`AnalysisOptions::max_origins`], see
/// `src/taint/ssa_transfer/state.rs::effective_max_origins`.
pub const DEFAULT_MAX_ORIGINS: u32 = 32;

/// Minimum permitted `max_origins` value.  A cap of `0` would make origin
/// tracking impossible (every merge would truncate); the test override
/// still accepts `0` through its own path, but runtime config clamps to
/// at least `1` so production scans always carry *some* provenance.
pub const MIN_MAX_ORIGINS: u32 = 1;

/// Default upper bound on the number of abstract heap objects tracked per
/// intra-procedural points-to set.  Set to `32`, high enough that
/// realistic factory/builder/DI patterns (routine 10–30 allocation sites
/// aliased into one variable) stay precise, low enough to keep
/// `HeapState` join/clone cost bounded in the worklist.  Tunable via
/// [`AnalysisOptions::max_pointsto`], see
/// `src/ssa/heap.rs::effective_max_pointsto`.
pub const DEFAULT_MAX_POINTSTO: u32 = 32;

/// Minimum permitted `max_pointsto` value.  A cap of `0` would make
/// points-to tracking impossible; runtime config clamps to at least `1`.
pub const MIN_MAX_POINTSTO: u32 = 1;

/// Options for the symbolic-execution pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SymexOptions {
    /// Run the symex pass at all.  When `false`, findings get no
    /// `symbolic` verdict and cross-file body extraction is skipped.
    pub enabled: bool,
    /// Persist and consult cross-file SSA bodies so symex can model
    /// callees defined in other files.
    pub cross_file: bool,
    /// Dive into intra-file callee bodies during symex (k ≥ 2 via the
    /// interprocedural frame stack).
    pub interprocedural: bool,
    /// Use the SMT backend when available.  Only meaningful when nyx is
    /// compiled with the `smt` feature; silently ignored otherwise.
    pub smt: bool,
}

impl Default for SymexOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            cross_file: true,
            interprocedural: true,
            smt: true,
        }
    }
}

/// Whether a read of the process environment is untrusted input.
///
/// The label tables of every language carry both readings of an
/// environment read (`getenv`, `os.Getenv`, `os.environ`, `process.env`,
/// `System.getenv`, `ENV`, `$_ENV`, `env::var`); this setting picks one at
/// run time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum EnvSourcePolicy {
    /// Environment reads are inputs of whoever runs the program, not
    /// attacker sources.  A read keeps that standing only when it names
    /// its variable with a literal that no web server or CI runner fills
    /// from remote input (CGI request variables, `HTTP_*`, pull request
    /// metadata); any other read stays an attacker source.  The value can
    /// still hold a secret, so sending it out of the process is reported.
    Operator,
    /// Every environment read is an attacker source.
    Attacker,
}

impl EnvSourcePolicy {
    /// The policy of this build when nothing selects one: attacker sources
    /// in builds with the `dynamic` feature, operator inputs without it.
    pub const BUILD_DEFAULT: EnvSourcePolicy = if cfg!(feature = "dynamic") {
        EnvSourcePolicy::Attacker
    } else {
        EnvSourcePolicy::Operator
    };

    /// Parse the config and `NYX_ENV_SOURCES` spelling, ignoring ASCII case.
    pub fn parse(s: &str) -> Option<EnvSourcePolicy> {
        if s.eq_ignore_ascii_case("operator") {
            Some(EnvSourcePolicy::Operator)
        } else if s.eq_ignore_ascii_case("attacker") {
            Some(EnvSourcePolicy::Attacker)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EnvSourcePolicy::Operator => "operator",
            EnvSourcePolicy::Attacker => "attacker",
        }
    }
}

impl Default for EnvSourcePolicy {
    fn default() -> Self {
        EnvSourcePolicy::BUILD_DEFAULT
    }
}

/// Stable configuration for the analysis engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AnalysisOptions {
    /// Path-constraint solving.  Prunes infeasible paths from the taint
    /// worklist and records unsat contexts in findings.
    pub constraint_solving: bool,
    /// Abstract interpretation: interval/string/bit domains carried through
    /// the SSA worklist and used to suppress provably safe sinks.
    pub abstract_interpretation: bool,
    /// k=1 context-sensitive inlining for intra-file callees.
    pub context_sensitive: bool,
    /// Symbolic-execution pipeline.
    pub symex: SymexOptions,
    /// Demand-driven backwards taint analysis from sinks.
    ///
    /// When enabled, after forward pass 2 completes, a backwards walk runs
    /// from each sink's tainted SSA operands to corroborate or rule out the
    /// forward finding.  Corroborated findings get a `backwards-confirmed`
    /// note; flows the backward walk proves infeasible get a
    /// `backwards-infeasible` note that caps confidence.  Defaults off.
    pub backwards_analysis: bool,
    /// Per-file tree-sitter parse timeout in milliseconds.  `0` disables the
    /// cap entirely (not recommended outside of controlled benchmarks).
    pub parse_timeout_ms: u64,
    /// Maximum taint origins retained per lattice value.
    ///
    /// Controls both [`crate::taint::domain::VarTaint::origins`] and
    /// the equivalent per-object bound inside the heap state.  When a
    /// merge would exceed this bound, origins are dropped deterministically
    /// (sorted by source location) and an
    /// [`crate::engine_notes::EngineNote::OriginsTruncated`] note is
    /// recorded on the affected finding.  Raising this reduces the
    /// chance of silent under-reporting at the cost of slightly wider
    /// lattice values.  See [`DEFAULT_MAX_ORIGINS`].
    pub max_origins: u32,
    /// Maximum abstract heap objects retained per intra-procedural
    /// points-to set.
    ///
    /// When an allocation-site union would exceed this bound, the
    /// largest-keyed heap objects are dropped and an
    /// [`crate::engine_notes::EngineNote::PointsToTruncated`] note is
    /// recorded.  Taint flows that should have reached the dropped
    /// objects via this aliasing path are lost (under-report).  Raise
    /// for factory-heavy codebases where truncation is observed; lower
    /// only when points-to width is a measured bottleneck.  See
    /// [`DEFAULT_MAX_POINTSTO`].
    pub max_pointsto: u32,
    /// Whether environment reads are attacker sources.  See
    /// [`EnvSourcePolicy`]; the default depends on the build.
    pub env_sources: EnvSourcePolicy,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            constraint_solving: true,
            abstract_interpretation: true,
            context_sensitive: true,
            symex: SymexOptions::default(),
            backwards_analysis: false,
            parse_timeout_ms: DEFAULT_PARSE_TIMEOUT_MS,
            max_origins: DEFAULT_MAX_ORIGINS,
            max_pointsto: DEFAULT_MAX_POINTSTO,
            env_sources: EnvSourcePolicy::BUILD_DEFAULT,
        }
    }
}

/// Process-wide installed options.  Accessors fall back to
/// [`AnalysisOptions::default`] (with env-var overrides for backward
/// compatibility) until a caller installs a value.
///
/// A `RwLock` is used rather than a `OnceLock` so that long-lived callers
/// (notably `nyx serve`, which resolves the engine profile per scan
/// request) can replace the installed options between scans via
/// [`reinstall`].  Within a single scan run, engine toggles must not
/// change mid-flight, the caller is responsible for that invariant
/// (`JobManager`'s single-scan guarantee provides it in the server).
static RUNTIME: RwLock<Option<AnalysisOptions>> = RwLock::new(None);

/// Install the process-wide analysis options, first-wins.  Subsequent
/// calls are a no-op and return `false`, matching the semantics the CLI
/// entry point relies on (one install per process lifetime for non-serve
/// commands).  Servers that resolve options per request should use
/// [`reinstall`] instead.
pub fn install(opts: AnalysisOptions) -> bool {
    let mut guard = RUNTIME.write().expect("analysis options RwLock poisoned");
    if guard.is_some() {
        return false;
    }
    *guard = Some(opts);
    publish_hot(&opts);
    true
}

/// Replace the installed options unconditionally.  Intended for the HTTP
/// server's scan thread, which re-resolves the engine profile from each
/// incoming request; `install`'s first-wins semantics would otherwise
/// pin the first scan's choice for the lifetime of the server.  Callers
/// must ensure no scan is concurrently reading `current()`, in practice
/// this means calling `reinstall` before the scan's rayon pool starts.
pub fn reinstall(opts: AnalysisOptions) {
    let mut guard = RUNTIME.write().expect("analysis options RwLock poisoned");
    *guard = Some(opts);
    publish_hot(&opts);
}

/// Lock-free mirror of the installed options for the hot-path scalar
/// accessors.  The taint worklist reads `max_origins` once per origin
/// push; an `RwLock` read there is an atomic RMW on a cache line shared by
/// every rayon worker.  `HOT_FLAGS` bit 0 = installed, bit 1 =
/// `constraint_solving`, bit 2 = `abstract_interpretation`.  Writers
/// (`install` / `reinstall`) update the mirror while holding the write
/// lock, with `HOT_FLAGS` stored last (Release) so a reader that sees the
/// installed bit also sees the scalar fields.  Bit 3 = `env_sources` is
/// [`EnvSourcePolicy::Attacker`].
static HOT_FLAGS: AtomicU8 = AtomicU8::new(0);
static HOT_MAX_ORIGINS: AtomicU32 = AtomicU32::new(0);
static HOT_MAX_POINTSTO: AtomicU32 = AtomicU32::new(0);

fn publish_hot(opts: &AnalysisOptions) {
    HOT_MAX_ORIGINS.store(opts.max_origins, Ordering::Relaxed);
    HOT_MAX_POINTSTO.store(opts.max_pointsto, Ordering::Relaxed);
    let flags = 1u8
        | (u8::from(opts.constraint_solving) << 1)
        | (u8::from(opts.abstract_interpretation) << 2)
        | (u8::from(opts.env_sources == EnvSourcePolicy::Attacker) << 3);
    HOT_FLAGS.store(flags, Ordering::Release);
}

#[inline]
fn hot_flags() -> Option<u8> {
    let f = HOT_FLAGS.load(Ordering::Acquire);
    (f & 1 != 0).then_some(f)
}

/// Read the active options.  Returns the installed runtime when present,
/// otherwise defaults merged with env-var fallbacks (legacy path).
pub fn current() -> AnalysisOptions {
    if let Some(rt) = *RUNTIME.read().expect("analysis options RwLock poisoned") {
        return rt;
    }
    // Legacy env-var fallback: applies only when no runtime has been
    // installed (primarily for library consumers and old tests).  Logged
    // at debug level so CI/test output isn't spammed.
    AnalysisOptions {
        constraint_solving: env_bool_default("NYX_CONSTRAINT", true),
        abstract_interpretation: env_bool_default("NYX_ABSTRACT_INTERP", true),
        context_sensitive: env_bool_default("NYX_CONTEXT_SENSITIVE", true),
        symex: SymexOptions {
            enabled: env_bool_default("NYX_SYMEX", true),
            cross_file: env_bool_default("NYX_CROSS_FILE_SYMEX", true),
            interprocedural: env_bool_default("NYX_SYMEX_INTERPROC", true),
            smt: env_bool_default("NYX_SMT", true),
        },
        backwards_analysis: env_bool_default("NYX_BACKWARDS", false),
        parse_timeout_ms: env_u64_default("NYX_PARSE_TIMEOUT_MS", DEFAULT_PARSE_TIMEOUT_MS),
        max_origins: env_u32_default("NYX_MAX_ORIGINS", DEFAULT_MAX_ORIGINS).max(MIN_MAX_ORIGINS),
        max_pointsto: env_u32_default("NYX_MAX_POINTSTO", DEFAULT_MAX_POINTSTO)
            .max(MIN_MAX_POINTSTO),
        env_sources: env_policy_default("NYX_ENV_SOURCES"),
    }
}

/// Env-derived fallback for the hot-path scalar accessors below.  Resolved
/// once per process: `current()` re-reads every `NYX_*` variable on each
/// call, which is a libc `getenv` scan under a global lock and dominates
/// taint-engine self-time when no runtime is installed (library use,
/// benches).  Only the fields read by the cheap accessors are cached; the
/// toggles that tests flip mid-process (`NYX_CONTEXT_SENSITIVE`,
/// `NYX_BACKWARDS`) keep going through `current()`.
fn env_fallback() -> &'static AnalysisOptions {
    static FALLBACK: std::sync::OnceLock<AnalysisOptions> = std::sync::OnceLock::new();
    FALLBACK.get_or_init(|| AnalysisOptions {
        constraint_solving: env_bool_default("NYX_CONSTRAINT", true),
        abstract_interpretation: env_bool_default("NYX_ABSTRACT_INTERP", true),
        max_origins: env_u32_default("NYX_MAX_ORIGINS", DEFAULT_MAX_ORIGINS).max(MIN_MAX_ORIGINS),
        max_pointsto: env_u32_default("NYX_MAX_POINTSTO", DEFAULT_MAX_POINTSTO)
            .max(MIN_MAX_POINTSTO),
        env_sources: env_policy_default("NYX_ENV_SOURCES"),
        ..AnalysisOptions::default()
    })
}

/// Same value as `current().constraint_solving`, without the per-call env scan.
pub fn constraint_solving() -> bool {
    hot_flags().map_or_else(|| env_fallback().constraint_solving, |f| f & 2 != 0)
}

/// Same value as `current().abstract_interpretation`, without the per-call env scan.
pub fn abstract_interpretation() -> bool {
    hot_flags().map_or_else(|| env_fallback().abstract_interpretation, |f| f & 4 != 0)
}

/// Same value as `current().max_origins`, without the per-call env scan.
pub fn max_origins() -> u32 {
    hot_flags().map_or_else(
        || env_fallback().max_origins,
        |_| HOT_MAX_ORIGINS.load(Ordering::Relaxed),
    )
}

/// Same value as `current().max_pointsto`, without the per-call env scan.
pub fn max_pointsto() -> u32 {
    hot_flags().map_or_else(
        || env_fallback().max_pointsto,
        |_| HOT_MAX_POINTSTO.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
thread_local! {
    static ATTACKER_ENV_FIXTURES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Select attacker-controlled environment inputs for one source-analysis fixture.
/// The override lasts until the last guard on this thread drops.
#[cfg(test)]
#[must_use]
pub(crate) fn attacker_environment_fixture() -> impl Drop {
    struct Guard(std::marker::PhantomData<std::rc::Rc<()>>);
    impl Drop for Guard {
        fn drop(&mut self) {
            ATTACKER_ENV_FIXTURES.with(|active| active.set(active.get() - 1));
        }
    }
    ATTACKER_ENV_FIXTURES.with(|active| active.set(active.get() + 1));
    Guard(std::marker::PhantomData)
}

/// The active environment policy without the per-call env scan.
/// Read by label classification on every node.
pub fn env_source_policy() -> EnvSourcePolicy {
    #[cfg(test)]
    if ATTACKER_ENV_FIXTURES.get() > 0 {
        return EnvSourcePolicy::Attacker;
    }
    hot_flags().map_or_else(
        || env_fallback().env_sources,
        |f| {
            if f & 8 != 0 {
                EnvSourcePolicy::Attacker
            } else {
                EnvSourcePolicy::Operator
            }
        },
    )
}

/// True when environment reads are operator inputs (see
/// [`EnvSourcePolicy::Operator`]).
#[inline]
pub fn env_reads_are_operator_input() -> bool {
    env_source_policy() == EnvSourcePolicy::Operator
}

fn env_policy_default(key: &str) -> EnvSourcePolicy {
    std::env::var(key)
        .ok()
        .and_then(|v| EnvSourcePolicy::parse(v.trim()))
        .unwrap_or(EnvSourcePolicy::BUILD_DEFAULT)
}

fn env_bool_default(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => !(v == "0" || v.eq_ignore_ascii_case("false")),
        Err(_) => default,
    }
}

fn env_u64_default(key: &str, default: u64) -> u64 {
    match std::env::var(key) {
        Ok(v) => v.parse::<u64>().unwrap_or(default),
        Err(_) => default,
    }
}

fn env_u32_default(key: &str, default: u32) -> u32 {
    match std::env::var(key) {
        Ok(v) => v.parse::<u32>().unwrap_or(default),
        Err(_) => default,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_documented() {
        let opts = AnalysisOptions::default();
        assert!(opts.constraint_solving);
        assert!(opts.abstract_interpretation);
        assert!(opts.context_sensitive);
        assert!(opts.symex.enabled);
        assert!(opts.symex.cross_file);
        assert!(opts.symex.interprocedural);
        assert!(opts.symex.smt);
        assert!(!opts.backwards_analysis, "backwards analysis defaults off");
        assert_eq!(opts.parse_timeout_ms, DEFAULT_PARSE_TIMEOUT_MS);
        assert_eq!(opts.max_origins, DEFAULT_MAX_ORIGINS);
        assert_eq!(opts.max_pointsto, DEFAULT_MAX_POINTSTO);
        assert_eq!(opts.env_sources, EnvSourcePolicy::BUILD_DEFAULT);
    }

    #[test]
    fn env_source_policy_default_follows_the_build() {
        // A build with the dynamic verifier treats environment reads as
        // attacker sources unless told otherwise; a static build treats
        // them as operator input.
        #[cfg(feature = "dynamic")]
        assert_eq!(EnvSourcePolicy::default(), EnvSourcePolicy::Attacker);
        #[cfg(not(feature = "dynamic"))]
        assert_eq!(EnvSourcePolicy::default(), EnvSourcePolicy::Operator);
    }

    #[test]
    fn attacker_environment_fixture_lasts_until_the_last_guard_drops() {
        let first = attacker_environment_fixture();
        let second = attacker_environment_fixture();
        drop(first);
        assert_eq!(env_source_policy(), EnvSourcePolicy::Attacker);
        drop(second);
        assert_eq!(ATTACKER_ENV_FIXTURES.get(), 0);
    }

    #[test]
    fn env_source_policy_parses_both_spellings() {
        assert_eq!(
            EnvSourcePolicy::parse("Operator"),
            Some(EnvSourcePolicy::Operator)
        );
        assert_eq!(
            EnvSourcePolicy::parse("ATTACKER"),
            Some(EnvSourcePolicy::Attacker)
        );
        assert_eq!(EnvSourcePolicy::parse("trusted"), None);
        let opts: AnalysisOptions = toml::from_str("env_sources = \"operator\"").unwrap();
        assert_eq!(opts.env_sources, EnvSourcePolicy::Operator);
        let opts: AnalysisOptions = toml::from_str("env_sources = \"attacker\"").unwrap();
        assert_eq!(opts.env_sources, EnvSourcePolicy::Attacker);
        assert!(toml::from_str::<AnalysisOptions>("env_sources = \"trusted\"").is_err());
    }

    #[test]
    fn toml_roundtrip() {
        let opts = AnalysisOptions {
            constraint_solving: false,
            abstract_interpretation: true,
            context_sensitive: false,
            symex: SymexOptions {
                enabled: true,
                cross_file: false,
                interprocedural: true,
                smt: false,
            },
            backwards_analysis: true,
            parse_timeout_ms: 5_000,
            max_origins: 64,
            max_pointsto: 48,
            env_sources: EnvSourcePolicy::Operator,
        };
        let s = toml::to_string(&opts).unwrap();
        let back: AnalysisOptions = toml::from_str(&s).unwrap();
        assert_eq!(opts, back);
    }
}
