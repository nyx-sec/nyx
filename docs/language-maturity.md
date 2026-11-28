# Language Maturity Matrix

Support tiers describe how deeply Nyx analyzes each language. They account for
the rules it ships, the language features exercised by its tests, and the
constructs that can hide a finding in real code.

## Tier Summary

| Support tier | Languages | What to expect |
| --- | --- | --- |
| Stable | Python, JavaScript, TypeScript, Go, Java, PHP, Ruby, Rust | Broad source and sink coverage, rules that distinguish argument roles, and regression tests for how values flow through functions. Framework coverage varies by language. |
| Preview | C, C++ | Common library calls and direct flows are covered. An indirect call or a write through an aliased pointer can break the trace. |

## Rule Coverage

All ten languages have input sources that can carry every taint category and
registered sink rules that inspect individual arguments. The table counts
distinct sink categories in each language’s built-in `RULES` table. Categories
added only by argument-aware or framework-specific rules are outside this
count. [Language rules](https://github.com/nyx-sec/nyx/tree/master/src/labels)

| Language | Base sink classes | Scored cases | Examples of library or framework coverage |
| --- | ---: | ---: | --- |
| Python | 13 | 206 | Flask, Django |
| JavaScript | 14 | 198 | Express, Koa, Fastify |
| TypeScript | 14 | 100 | Express, Fastify |
| Go | 9 | 152 | net/http, Gin, Echo |
| Java | 14 | 127 | Spring, Hibernate |
| PHP | 11 | 87 | PDO, Laravel |
| Ruby | 14 | 118 | Rails, OpenURI |
| Rust | 9 | 173 | Axum, Actix, sqlx |
| C | 6 | 66 | stdio, libcurl |
| C++ | 6 | 38 | STL containers, libcurl |

At `4a371611`, all ten languages scored 100% rule-level F1 on the enabled
benchmark cases (1,265 scored, 14 disabled). The two earlier main-branch
runs linked below recorded the same per-language results on the same corpus.
These scores measure agreement with the fixture expectations.
[Baseline accuracy job](https://github.com/nyx-sec/nyx/actions/runs/45284255732/job/138076328111) · [Run at `6c3bed9e`](https://github.com/nyx-sec/nyx/actions/runs/45205069187) · [Run at `8de5216d`](https://github.com/nyx-sec/nyx/actions/runs/45087189426)

The SSA equivalence suite lowers fixtures in all ten languages and checks
structural invariants. Each language also has a scored case that follows a
path check across a function call. Together these exercise both the internal
representation and the findings a user sees.
[SSA equivalence tests](https://github.com/nyx-sec/nyx/blob/master/tests/ssa_equivalence_tests.rs) · [Benchmark manifest](https://github.com/nyx-sec/nyx/blob/master/tests/benchmark/ground_truth.json)

---

## Per-Language Detail

### Stable tier

#### Python

Tests cover calls from two sites into the same helper, including a constant
argument at one site and a request value at the other. Argument-aware rules
also model the shell option on Python subprocess calls.

#### JavaScript

Nyx tracks values between top-level code and functions. DOM rules such as
`setAttribute` use the attribute name to decide how to check the value.
Cross-file tests exercise callbacks and HTML sanitizers. Dynamic property
names can make a trace less precise.

#### TypeScript

TSX and JSX grammars are wired, and discriminated-union narrowing, generic
erasure, decorator flow, and interface dispatch are validated against
adversarial type-system stressors. Fixtures: a dedicated `.ts` / `.tsx` set
under `tests/fixtures/` plus the benchmark cases.

Blind spot: `as any` casts and `any`-typed flows are handled conservatively,
treated as tainted.

#### Go

`strings.Replace` and `strings.ReplaceAll` count as a sanitiser only when the
literal pair is a complete escape for the cap (see the symex limitations in
[advanced-analysis](advanced-analysis.md)). A strip of a single shell
metacharacter such as `;` is not one, so the `go-safe-009` fixture validates
through a `strconv.Atoi` round trip instead.

Argument-aware rules distinguish the URL from the other arguments to HTTP
clients. Symbolic-execution fixtures cover URL escaping and paths through a
`switch`. Calls through an implicitly satisfied Go interface can lose
precision because the hierarchy pass does not enumerate its implementations.

#### Java

Nyx models Spring, JPA and Hibernate. For `Files.write`, it checks the path
argument separately from the bytes being written. Fixtures cover URL
encoding, switch branches and receiver types. Calls on unusual builder chains
depend on Nyx being able to infer the receiver type.

#### PHP

For a parameterized database call, Nyx distinguishes the SQL text from the
bound values. Fixtures cover closures, path validation across functions and
the difference between a constant query and a query built from request data.

#### Ruby

SSRF coverage includes `URI.open` and the low-level `OpenURI.open_uri` it
delegates to (the canonical CarrierWave CVE-2021-21288 sink). Statement-level
chained-call wrappers (`YAML.safe_load(File.read(filename))`,
`Marshal.load(File.read(p))`, `String.new(File.read(x))`) classify the inner
sink for cross-function summary extraction, so the outer call does not strip
the sink classification on the helper.

Ruby’s control-flow tests cover exception edges through `begin`, `rescue` and
`ensure`. Symbolic-execution fixtures also exercise Ruby’s string-escaping
functions.

#### Rust

Rust’s argument-aware rules distinguish filesystem paths from data being
written and SQL text from bound parameters. The rules cover SQL libraries
such as `sqlx` and `rusqlite`, deserialization, and outbound HTTP clients
including `reqwest`, `hyper`, `surf` and `ureq`.

Rust fixtures exercise path checks across function calls, including helpers
that return an `Option` and callers that inspect it in a `match` arm.

Native calls through FFI can take the data flow outside the Rust source that
Nyx can analyze.

### Beta tier

No language currently falls in this tier.

### Preview tier

C and C++ score well on the benchmark, including cases that pass data through
a helper. Their Preview classification reflects the prevalence of indirect
calls and pointer aliasing in systems code. Those constructs can hide a
flow even when Nyx recognizes both the input and the eventual operation.

Field-sensitive analysis can follow a direct field access. Writes through
arbitrary pointer aliases and updates to individual array elements can still
lose the connection between an input and its use.
[Pointer-analysis limits](advanced-analysis.md)

#### C

Nyx models argument roles in calls such as `fprintf`, where the format
string and its arguments serve different purposes. A control-flow regression
test checks that Nyx distinguishes a call through a local function pointer
from a direct call to a function of the same name. The pointer’s target can
still be unresolved. [Control-flow tests](https://github.com/nyx-sec/nyx/blob/master/src/cfg/cfg_tests.rs)

#### C++

- STL container flow through `std::vector`, `std::string`, and map containers:
  `vec.push_back(tainted)` then `vec.front().c_str()` carries taint into a
  downstream `system()` sink. `std::map::insert_or_assign`, `find`, `count`,
  `at`, and `data` participate in the container store/load model.
- Inline class member functions: bodies of `class C { void run(...) { ... } };`
  become their own functions, so an intra-file `inner.run(input)` resolves to
  the body summary. Same for `struct_specifier`, `union_specifier`,
  `enum_specifier`, `template_declaration`, and `extern "C"` blocks.
- Lambda passthrough: `auto echo = [](const char* s) { return s; };` carries
  argument taint into the result via default call-argument propagation.
- Builder chains: `Socket::builder().host(user).port(8080).connect()` resolves
  the chained returns and fires on `.connect()` when `user` is tainted; the
  safe variant with a hardcoded host stays quiet.
- Numeric sanitizers: the full `std::sto*` set (`stoll`, `stoull`, `stold`
  included) and the C-stdlib forms (`atoi`, `atof`, `strtol`, etc.) clear all
  caps when called.
- Extensions: `.cc`, `.cxx`, `.hpp`, `.hxx`, `.hh`, and `.h++` are recognized
  as C++ alongside `.cpp` and `.c++`. `.h` still routes to C, intentionally,
  since it's ambiguous without a build system.

---

## How the tiers were assigned

Rule breadth, benchmark performance and advanced-analysis fixtures determine
the tier. Structural gaps in common language features can warrant Preview even
when the benchmark score is high.

**Stable** requires all three:

- ≥ 8 vulnerability classes with both source and sink matchers, and at least
  one class with argument-role-aware **gated-sink** modeling (e.g.
  `setAttribute("href", url)` only flags href-like attrs).
- Benchmark F1 ≥ 95% on a corpus of ≥ 25 cases.
- Fixtures for the language that exercise advanced analysis (SSA lowering,
  context-sensitivity, symbolic execution, abstract interpretation).

**Beta** applies when a language scores in the mid-90s or higher on a
meaningful corpus but falls short of at least one Stable criterion.

**Preview** means documented structural blind spots for constructs pervasive in
typical codebases for that language: for C and C++, deep pointer aliasing,
function pointers, and array-element taint (STL container flow and builder
chains have moved off that list). Synthetic-corpus F1 is not a reliable signal
at this tier, since a clean report can coexist with structural gaps.

No language currently sits in the **Experimental** tier; it is reserved for
future additions whose corpus has not yet stabilised.

---

## What this means for you

For a Stable language, check which of your frameworks and libraries Nyx
recognizes when deciding which findings should fail CI. For C and C++,
review pointer-heavy paths with a complementary tool such as clang-tidy or
the Clang Static Analyzer.

When reassessing a tier, inspect the language’s source and sink rules, its
advanced-analysis fixtures and sustained per-language benchmark results.
A higher score on the same corpus cannot demonstrate coverage of a language
feature the corpus does not exercise.
