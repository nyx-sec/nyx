//! AST query traversal and rule-specific filtering.

mod c_family;
mod java;
mod java_classpath_crypto;
mod javascript;
mod literals;
mod php;
mod python;
mod python_code;
mod ruby;

use super::paths::{is_test_file, is_test_support_path, is_test_suppressible_pattern};
use super::source::ParsedSource;
use crate::commands::scan::Diag;
use crate::evidence::{Evidence, SpanEvidence};
use crate::patterns::{FindingCategory, PatternCategory};
use crate::utils::{Config, query_cache};
use tree_sitter::{QueryCursor, StreamingIterator};

use c_family::{is_c_buffer_call_literal_safe, is_cpp_cast_target_type_safe};
#[cfg(not(feature = "dynamic"))]
pub(super) use java::{JavaMemo, JavaReaderMemo};
use java::{java_execute_concat_may_be_sql, java_invoke_may_be_reflective};
#[cfg(not(feature = "dynamic"))]
use java::{java_invoke_target_named_by_literal, java_readobject_receiver_is_format_reader};
use javascript::{
    is_js_allowlisted_origin_header, is_js_assignment_of_constant, is_js_cookie_options_pair,
    is_js_error_shorthand_a_message, is_nextjs_production_source_maps_setting,
};
use literals::{find_enclosing_call, is_call_all_args_literal};
use php::{
    is_php_assert_string_first_arg, is_php_include_param_passthrough,
    is_php_unserialize_allowed_classes_restricted, is_php_unserialize_inside_phpunit_assertion,
    is_php_unserialize_magic_method_passthrough, is_php_weak_hash_non_crypto_use,
};
pub(super) use python::is_python_deser_inside_unittest_assertion;
use python::{is_python_sandboxed_jinja_from_string, python_sql_arg0_is_constant};
pub(super) use ruby::is_ruby_deser_inside_test_assertion;
use ruby::{is_ruby_eval_string_arg, is_ruby_send_closed_set_arg};

impl ParsedSource<'_> {
    /// Run AST pattern queries and return diagnostics.
    pub(super) fn run_ast_queries(
        &self,
        cfg: &Config,
        globals: Option<&crate::summary::GlobalSummaries>,
        scan_root: Option<&std::path::Path>,
    ) -> Vec<Diag> {
        let root = self.tree.root_node();
        let namespace = std::cell::LazyCell::new(|| {
            let root = scan_root.map(|p| p.to_string_lossy());
            crate::symbol::namespace_with_package(
                &self.file_path_str,
                root.as_deref(),
                cfg.module_graph.as_deref(),
            )
        });
        let getter = |accessor: &crate::cfg::rust_format_dirs::StringAccessor| {
            globals.is_some_and(|g| {
                crate::cfg::rust_format_dirs::accessor_forwards_string(accessor, g, &namespace)
            })
        };
        let mut cursor = QueryCursor::new();
        let mut out = Vec::new();
        let in_test_file = is_test_file(self.rel_path) || is_test_support_path(self.rel_path);

        // Fast path: one combined multi-pattern query walks the AST ONCE for
        // all rules, instead of the legacy loop's one full tree walk per rule
        // (`O(rules × nodes)` traversal collapses to `O(nodes)`, and
        // tree-sitter tests every rule in a single matcher pass). The output is
        // re-sorted/deduped by `finalize_diags`, so the combined query's
        // different match emission order is irrelevant — only the diag *set*
        // matters, and a combined query yields the exact union of the per-rule
        // matches. `NYX_DISABLE_QUERY_COMBINE=1` forces the legacy loop
        // (single-binary A/B + fallback when the combined query fails to build).
        if let Some(cq) = query_cache::combined_for_lang(self.lang_slug, self.ts_lang.clone())
            .as_ref()
            .as_ref()
            .filter(|_| !query_combine_disabled())
        {
            let mut matches = cursor.matches(&cq.query, root, self.bytes);
            while let Some(m) = matches.next() {
                let slot = &cq.slots[m.pattern_index];
                if slot.meta.severity > cfg.scanner.min_severity {
                    continue;
                }
                if in_test_file && is_test_suppressible_pattern(slot.meta.id) {
                    continue;
                }
                let vuln = m
                    .captures
                    .iter()
                    .find(|c| Some(c.index) == cq.vuln_capture_index)
                    .map(|c| c.node);
                if let Some(cap) = m
                    .captures
                    .iter()
                    .find(|c| c.index == slot.primary_capture_index)
                    && let Some(diag) =
                        self.ast_query_diag(&slot.meta, cap.node, vuln, cfg, &getter)
                {
                    out.push(diag);
                }
            }
            return out;
        }

        // Legacy fallback: one `QueryCursor::matches` (one full tree walk) per
        // rule. Kept as the combined-query fallback and the bit-identity oracle.
        let compiled = query_cache::for_lang(self.lang_slug, self.ts_lang.clone());
        for cq in compiled.iter() {
            if cq.meta.severity > cfg.scanner.min_severity {
                continue;
            }
            // Suppress noise-prone patterns in test files
            if in_test_file && is_test_suppressible_pattern(cq.meta.id) {
                continue;
            }
            let vuln_idx = cq.query.capture_index_for_name("vuln");
            let mut matches = cursor.matches(&cq.query, root, self.bytes);
            while let Some(m) = matches.next() {
                let vuln = m
                    .captures
                    .iter()
                    .find(|c| Some(c.index) == vuln_idx)
                    .map(|c| c.node);
                if let Some(cap) = m.captures.iter().find(|c| c.index == 0)
                    && let Some(diag) = self.ast_query_diag(&cq.meta, cap.node, vuln, cfg, &getter)
                {
                    out.push(diag);
                }
            }
        }
        out
    }

    /// Apply the Layer A–H suppression recognisers to one pattern match and,
    /// when it survives, build the [`Diag`]. `meta` is the matched rule's
    /// metadata; `cap_node` is the rule's primary capture node — the legacy
    /// `c.index == 0` anchor — used both by the recognisers (which walk up to
    /// the enclosing call) and as the finding span position. Returns `None`
    /// when a recogniser suppresses the match. Shared verbatim by the
    /// combined-query fast path and the legacy per-rule loop so they cannot drift.
    ///
    /// `vuln_node` is the rule's `@vuln` capture.  Layer A checks the
    /// arguments of that call when it is one: the primary capture of
    /// `java.cmdi.runtime_exec` is the `getRuntime` name inside the
    /// zero-arg receiver call, whose enclosing call is not the `exec`
    /// call being judged.
    fn ast_query_diag<'tree>(
        &self,
        meta: &crate::patterns::Pattern,
        cap_node: tree_sitter::Node<'tree>,
        mut vuln_node: Option<tree_sitter::Node<'tree>>,
        cfg: &Config,
        getter: &impl Fn(&crate::cfg::rust_format_dirs::StringAccessor) -> bool,
    ) -> Option<Diag> {
        let mut severity = meta.severity;
        let mut resolved_cipher = false;
        if meta.id == "java.crypto.weak_algorithm" {
            let call = cap_node.parent()?;
            let algorithm = java_classpath_crypto::resolve(
                call,
                self.bytes,
                self.path,
                cfg.java_resources.as_deref(),
            )?;
            if let java_classpath_crypto::Algorithm::Cipher(cipher_severity) = algorithm {
                severity = cipher_severity;
                resolved_cipher = true;
            }
            vuln_node = Some(call);
        }

        let layer_a_node = vuln_node
            .filter(|v| find_enclosing_call(*v) == Some(*v))
            .unwrap_or(cap_node);
        // Layer A: suppress Security findings on calls with all-literal args.
        //
        // Carve-outs for categories where the literal argument IS
        // the bug (algorithm choice, hardcoded secret, insecure
        // protocol scheme, unsafe config flag): suppression would
        // silence the actual signal.  Hash algorithms picked from
        // string literals (`MessageDigest.getInstance("MD5")`,
        // `hashlib.md5(b"…")`) are weak regardless of caller-side
        // data flow.
        if matches!(meta.id, "py.code_exec.eval" | "py.code_exec.exec") {
            if python_code::arguments_are_constant(layer_a_node, self.bytes, self.python_bindings())
            {
                return None;
            }
        } else if meta.category.finding_category() == FindingCategory::Security
            && !matches!(
                meta.category,
                PatternCategory::Crypto
                    | PatternCategory::Secrets
                    | PatternCategory::InsecureConfig
                    | PatternCategory::InsecureTransport
            )
            // Pointer writes and vector length changes depend on the receiver's storage.
            && !matches!(meta.id, "rs.memory.int_to_ptr" | "rs.memory.uninit")
            && is_call_all_args_literal(layer_a_node, self.bytes, self.lang_slug)
        {
            return None;
        }
        // Layer A1: Go `exec.Command("ping", "-c", "1", host)`.  `os/exec`
        // never starts a shell, so only the program position is a command;
        // a literal program that cannot run commands through its arguments
        // leaves nothing to inject, and a local or field named `exec` is not
        // the package (see `go_spawn_call_is_benign`).
        if meta.id == "go.cmdi.exec_command"
            && find_enclosing_call(layer_a_node)
                .is_some_and(|c| crate::labels::go_spawn_call_is_benign(c, self.bytes))
        {
            return None;
        }
        // Layer A1b: Go `db.Query("... LIKE ?", "%"+term+"%")`.  The query
        // matches a concatenation in any argument, but only one in the SQL
        // text is spliced into the statement; later ones are bind values.
        if meta.id == "go.sqli.query_concat"
            && find_enclosing_call(layer_a_node).is_some_and(|c| {
                crate::labels::go_sql_text_argument(c)
                    .is_none_or(|text| text.kind() != "binary_expression")
            })
        {
            return None;
        }
        // Layer A1c: Go `pkg.NewCipher(..)` reports only when `pkg` is an
        // import of a broken cipher package, not `aes` or a local named `des`.
        if meta.id == crate::patterns::go_cipher::RULE_ID {
            severity = crate::patterns::go_cipher::constructor_severity(vuln_node?, self.bytes)?;
        }
        if meta.id == crate::patterns::go_cipher::STATIC_IV.id
            && !vuln_node.is_some_and(|selector| {
                self.go_fixed_ivs
                    .get_or_init(|| {
                        crate::patterns::go_cipher::FixedIvs::build(
                            self.tree.root_node(),
                            self.bytes,
                        )
                    })
                    .reports(selector)
            })
        {
            return None;
        }
        if severity > cfg.scanner.min_severity {
            return None;
        }
        // Go JWT rules: the query finds the call shape only; the jwt package is
        // resolved through the imports and the call judged in `go_jwt`.
        if crate::patterns::go_jwt::is_rule(meta.id)
            && !vuln_node.is_some_and(|n| crate::patterns::go_jwt::confirms(meta.id, n, self.bytes))
        {
            return None;
        }
        // Go `math/rand` calls report only when the value is followed to a
        // secret (see `go_rand`).
        if meta.id == crate::patterns::go_rand::RULE_ID
            && !vuln_node.is_some_and(|call| {
                self.go_rand
                    .get_or_init(|| {
                        crate::patterns::go_rand::GoRandIndex::build(
                            self.tree.root_node(),
                            self.bytes,
                        )
                    })
                    .reports(call)
            })
        {
            return None;
        }
        // A Go connection or secret-named binding contains a literal credential.
        // Test helpers import testing even when their filename does not end in _test.go.
        if meta.id == crate::patterns::go_secrets::RULE_ID
            && (!crate::patterns::go_secrets::is_hardcoded_secret(
                cap_node,
                self.bytes,
                &self.go_fmt_receivers,
            ) || *self.go_imports_testing.get_or_init(|| {
                crate::patterns::go_secrets::imports_testing(self.tree.root_node(), self.bytes)
            }))
        {
            return None;
        }
        // Layer A1e: Go `gob.NewDecoder(r)`.  gob fills a concrete target's
        // declared fields only; into an interface-typed target it creates
        // whichever registered type the stream names, which is the weakness.
        if meta.id == "go.deser.gob_decode"
            && !vuln_node.is_some_and(|call| {
                crate::cfg::go_decode_target::gob_decoder_has_dynamic_target(call, self.bytes)
            })
        {
            return None;
        }
        // Go cookie rules: the query finds a cookie construction or write;
        // `go_cookie` resolves the packages and judges the sent attributes.
        if crate::patterns::go_cookie::is_rule(meta.id)
            && !vuln_node
                .is_some_and(|n| crate::patterns::go_cookie::confirms(meta.id, n, self.bytes))
        {
            return None;
        }
        // Layer A2: Python `execute(<constant SQL>, <bind values>)`.  Layer A
        // wants every argument literal, so the parameter tuple of a
        // parameterised query always defeated it.
        if matches!(meta.id, "py.sqli.execute_format" | "py.sqli.text_format")
            && self.lang_slug == "python"
            && python_sql_arg0_is_constant(cap_node, self.bytes)
        {
            return None;
        }
        // Layer A3: Python `yaml.load(stream, Loader=yaml.SafeLoader)`.
        if meta.id == "py.deser.yaml_load"
            && self.lang_slug == "python"
            && find_enclosing_call(cap_node)
                .is_some_and(|c| crate::cfg::python_shapes::yaml_loader_is_safe(c, self.bytes))
        {
            return None;
        }
        if meta.id == crate::patterns::python_cookie::RULE_ID
            && !vuln_node.is_some_and(|call| {
                crate::patterns::python_cookie::has_insecure_cookie(
                    call,
                    self.python_bindings(),
                    self.bytes,
                )
            })
        {
            return None;
        }
        if meta.id == crate::patterns::COOKIE_SECURE_RULE_ID
            && !vuln_node.is_some_and(|call| {
                crate::cfg::java_cookie::explicit_secure_state(call, self.bytes) == Some(false)
            })
        {
            return None;
        }
        if matches!(
            meta.id,
            "js.config.nextjs_production_source_maps" | "ts.config.nextjs_production_source_maps"
        ) && !vuln_node.is_some_and(|setting| {
            is_nextjs_production_source_maps_setting(setting, self.rel_path, self.bytes)
        }) {
            return None;
        }
        // Layer B: PHP `include $var` where $var is a formal parameter
        // of the immediately enclosing function/method/closure and is
        // not reassigned before the include.  This is the canonical
        // PHP autoloader / scope-isolated-include shape (composer's
        // ClassLoader, PSR-4 loaders, route-file loaders); the
        // pattern rule is heuristic without taint and over-fires
        // here.  A taint-aware sink check (the engine's
        // taint-unsanitised-flow rule) still catches the case where
        // a tainted value reaches the parameter at the call site.
        if meta.id == "php.path.include_variable"
            && self.lang_slug == "php"
            && is_php_include_param_passthrough(cap_node, self.bytes)
        {
            return None;
        }
        // Layer C: PHP `unserialize($x, ['allowed_classes' => [...]])`
        // or `unserialize($x, ['allowed_classes' => false])` ,
        // PHP 7+ structural mitigation against object injection.
        // When the call passes an `allowed_classes` option set to
        // either `false` (no class instantiation) or an array
        // literal of explicit class names, the deserialised data
        // cannot construct arbitrary user classes.  Skip
        // `allowed_classes => true` (the unsafe default) and
        // dynamic / variable values (let those fire).
        if meta.id == "php.deser.unserialize"
            && self.lang_slug == "php"
            && is_php_unserialize_allowed_classes_restricted(cap_node, self.bytes)
        {
            return None;
        }
        // Layer C2: PHP `Serializable::unserialize($input)` magic
        // method body — `public function unserialize($x) { ...
        // unserialize($x) ... }`.  This is the legacy
        // `Serializable` interface contract (deprecated since PHP
        // 8.1).  PHP itself invokes the method when restoring an
        // instance, so the body's `\unserialize($x)` call cannot
        // be removed without breaking the interface.  The
        // actionable signal is at the class level (the class
        // implements Serializable — fix is to migrate to
        // `__serialize` / `__unserialize`), not at this call
        // site.  Genuine deserialization sinks (free-function
        // `unserialize($_GET[..])`, helpers reading from session
        // / cache, etc.) keep firing because they are not inside
        // a method declaration named `unserialize` with a single
        // formal parameter passed straight to the call.
        if meta.id == "php.deser.unserialize"
            && self.lang_slug == "php"
            && is_php_unserialize_magic_method_passthrough(cap_node, self.bytes)
        {
            return None;
        }
        // Layer C3: PHP `unserialize($x)` inside a PHPUnit
        // assertion of the form
        // `$this->assertSame(LITERAL, unserialize($x))`
        // (or `assertEquals` / `assertNull` / static / self
        // / parent dispatch variants).  The literal expected
        // value bounds the unserialize result so the
        // call-site cannot release attacker-controlled
        // object graphs into the test process — failed
        // assertions abort the test rather than leak side
        // effects.  Drupal / Joomla / Nextcloud each carry
        // tens of these `Serializable` round-trip
        // assertions in their test trees and every firing
        // is noise.
        if meta.id == "php.deser.unserialize"
            && self.lang_slug == "php"
            && is_php_unserialize_inside_phpunit_assertion(cap_node, self.bytes)
        {
            return None;
        }
        // Layer C4: Python `pickle.loads` / `yaml.load` /
        // `shelve.open` / kindred deserialization sinks
        // wrapped in a `unittest.TestCase` assertion whose
        // other argument is a literal expected value (or
        // whose verb itself constrains the result, e.g.
        // `assertIsNone(pickle.loads(blob))`).  The
        // assertion bounds the deser result so attacker-
        // controlled blobs would fail loudly rather than
        // leak side effects out of the test boundary.
        // Mirrors the PHP Layer C3 recogniser; deferred
        // note in `project_realrepo_*.md` flagged the same
        // FP shape on Python test trees.
        if matches!(
            meta.id,
            "py.deser.pickle_loads" | "py.deser.yaml_load" | "py.deser.shelve_open"
        ) && self.lang_slug == "python"
            && is_python_deser_inside_unittest_assertion(cap_node, self.bytes)
        {
            return None;
        }
        // Layer C5: Ruby `Marshal.load` / `YAML.load` /
        // `Psych.load` wrapped in a Minitest assertion
        // (`assert_equal LIT, deser`, `assert_nil deser`,
        // `assert deser`, `refute_equal LIT, deser`, ...) or
        // an RSpec matcher chain (`expect(deser).to eq(LIT)`,
        // `expect(deser).to be_nil`, `be_a(TYPE)`, ...).
        // Same bounding semantics as the PHP / Python paths:
        // a poisoned blob fails the assertion loudly rather
        // than leak object-injection side effects out of
        // the test boundary.
        if matches!(meta.id, "rb.deser.marshal_load" | "rb.deser.yaml_load")
            && self.lang_slug == "ruby"
            && is_ruby_deser_inside_test_assertion(cap_node, self.bytes)
        {
            return None;
        }
        // Layer D: C/C++ buffer-overflow pattern rules
        // (`{c,cpp}.memory.strcpy`, `strcat`, `sprintf`) fire
        // syntactically on every call regardless of argument
        // bounds.  The pattern's stated danger ("no bounds
        // checking on destination buffer" / "no length limit on
        // output buffer") is only realisable when the source /
        // format-string contributes attacker-controlled length.
        // When the source argument is a string literal (or a
        // ternary of two string literals), the contributed length
        // is statically bounded, there is no overflow vector
        // for an attacker even if the destination buffer is
        // mis-sized.  Same principle for `sprintf` when the
        // format string is a literal containing no bare `%s`
        // (only width-bounded numeric / char specifiers, or
        // precision-bounded `%.<N>s` / `%.*s`).
        if (self.lang_slug == "c" || self.lang_slug == "cpp")
            && is_c_buffer_call_literal_safe(meta.id, cap_node, self.bytes)
        {
            return None;
        }
        // Layer E: C++ `reinterpret_cast<T>(x)` when T is a
        // type explicitly defined as safe by the C++ aliasing
        // rules — byte-pointer family (`char*`, `unsigned
        // char*`, `uint8_t*`, `std::byte*`, etc., per
        // [basic.lval]/11), `void*`, the integer round-trip
        // types `uintptr_t` / `intptr_t`, and the BSD-socket
        // `sockaddr` family (POSIX intentionally type-puns
        // `sockaddr*` <-> `sockaddr_in*` etc.).  A pattern
        // rule cannot tell these from genuinely dangerous
        // strict-aliasing UB casts, so it over-fires
        // dramatically on serialization, hashing, and
        // socket-API code where the cast is the canonical
        // (and standard-blessed) idiom.
        if self.lang_slug == "cpp" && is_cpp_cast_target_type_safe(meta.id, cap_node, self.bytes) {
            return None;
        }
        // Layer F: PHP `md5()` / `sha1()` flagged as weak hash
        // functions, but used in a non-cryptographic context
        // (ETag generation, cache-key / array-index hashing,
        // identifier fingerprinting, deduplication).  The
        // pattern rule cannot distinguish weak-hash crypto
        // misuse from these idiomatic uses, so it over-fires
        // on every `md5(...)` callsite regardless of the
        // surrounding consuming context.  Suppress when the
        // call's *consuming context* yields a name that
        // matches a recognised non-cryptographic identifier
        // pattern (variable / field / array-key / method
        // suffix).  Genuine weak-hash crypto misuse —
        // `$password_hash = md5(...)`, `$signature = md5(...)`,
        // `$tokenHash = md5(...)` — keeps firing because the
        // name contains an excluded crypto-keyword substring.
        if (meta.id == "php.crypto.md5" || meta.id == "php.crypto.sha1")
            && self.lang_slug == "php"
            && is_php_weak_hash_non_crypto_use(cap_node, self.bytes)
        {
            return None;
        }
        // Layer P: weak hash / insecure random whose every use is shown to
        // be a non-security use: an HTTP cache validator, a key of a memo
        // table the file creates, a timer delay, a sampling comparison, a
        // layout value, or a discarded result.  Any use the check cannot
        // see or classify (another file, an unknown call, a visible field,
        // a response, a comparison) keeps the finding.  See
        // `patterns::crypto_purpose`.
        if !resolved_cipher
            && let Some(kind) = crate::patterns::crypto_purpose::weak_crypto_rule_kind(meta.id)
        {
            use crate::patterns::crypto_purpose as cp;
            let value = vuln_node.unwrap_or(cap_node);
            if meta.id == "java.crypto.math_random"
                && !crate::cfg::java_call_uses_lang_math(value, self.bytes)
            {
                return None;
            }
            let source = match meta.id {
                "py.crypto.weak_digest"
                    if !crate::patterns::python::matches_weak_digest_factory(
                        value,
                        self.bytes,
                        self.python_bindings(),
                    ) =>
                {
                    return None;
                }
                "py.crypto.insecure_random" => crate::patterns::python::weak_random_source(
                    value,
                    self.bytes,
                    self.python_bindings(),
                )?,
                _ => cp::ValueSource::Expression(value),
            };
            let index = self
                .crypto_names
                .get_or_init(|| cp::NameIndex::build(self.tree.root_node(), self.bytes));
            if !cp::has_security_purpose(
                kind,
                cp::Lang::from_slug(self.lang_slug),
                source,
                self.bytes,
                index,
            ) {
                return None;
            }
        }

        // Layer G: Python `<env>.from_string(...)` where `<env>` is a
        // Jinja2 *sandboxed* environment
        // (`jinja2.sandbox.SandboxedEnvironment` /
        // `ImmutableSandboxedEnvironment`).  The `py.xss.jinja_from_string`
        // pattern fires syntactically on every `.from_string(...)` call,
        // but the sandbox blocks the attribute-traversal payloads
        // (`{{ ...__globals__.__builtins__... }}`) that make an
        // *unrestricted* `Environment` a template-injection-to-RCE sink.
        // Rendering untrusted input through a sandbox is the canonical
        // remediation (CVE-2024-32651 changedetection.io fix routes
        // notification bodies through
        // `ImmutableSandboxedEnvironment(...).from_string(...)`), so a
        // sandboxed receiver here is a false positive.  Plain
        // `Environment(loader=BaseLoader).from_string(x)` keeps firing.
        if meta.id == "py.xss.jinja_from_string"
            && self.lang_slug == "python"
            && is_python_sandboxed_jinja_from_string(cap_node, self.bytes)
        {
            return None;
        }
        // A formatted Flask response whose interpolations are escaped does
        // not need the syntactic make_response fallback.
        if meta.id == "py.xss.make_response_format"
            && vuln_node
                .or_else(|| find_enclosing_call(cap_node))
                .is_some_and(|call| {
                    crate::cfg::python_flask_html::make_response_body_is_safe(
                        call,
                        self.bytes,
                        self.python_bindings(),
                    )
                })
        {
            return None;
        }
        // Layer H: PHP `assert()` flagged as string-eval code
        // execution, but the matched string is the *description*
        // (second) argument of the modern PHP 7.2+
        // `assert(bool_expr, "message")` form — which PHP never
        // evaluates.  The query matches a `(string)` in any
        // argument slot, so it over-fires on the two-argument
        // form's description string (pervasive in PHPUnit / atoum
        // test suites).  Suppress unless the call's FIRST argument
        // is itself a string literal — the genuinely dangerous
        // `assert("code")` shape the rule targets.
        if meta.id == "php.code_exec.assert_string"
            && self.lang_slug == "php"
            && !is_php_assert_string_first_arg(cap_node)
        {
            return None;
        }
        // Layer I: Ruby `instance_eval` / `class_eval` / `module_eval`
        // flagged as string-eval code execution, but invoked in the BLOCK
        // form (`model.class_eval do … end` / `obj.instance_eval { … }`).
        // The rule query matches the method name with no argument
        // constraint, so it over-fires on the pervasive Ruby
        // metaprogramming DSL idiom (`included(model) { model.class_eval
        // do … end }` mixins, RSpec `subject.instance_eval { … }` probes)
        // where the evaluated code is a statically-authored block — there
        // is no injection surface.  These reflection methods evaluate code
        // dynamically only when passed a STRING argument
        // (`klass.class_eval("def #{m}; end")`), which lives in the call's
        // argument list; a `do … end` / `{ … }` block lives in the
        // separate `block:` field and a `&proc` block-pass is not a code
        // string either.  Suppress unless the call carries a code-string
        // argument.  Constant-string forms (`instance_eval("2 + 2")`) are
        // already handled by the Layer A all-literal-args suppression, so
        // what survives here is the genuinely dynamic
        // string-eval shape.
        if matches!(
            meta.id,
            "rb.code_exec.instance_eval" | "rb.code_exec.class_eval"
        ) && self.lang_slug == "ruby"
            && !is_ruby_eval_string_arg(cap_node)
        {
            return None;
        }
        #[cfg(not(feature = "dynamic"))]
        if meta.id == "rs.memory.dropped_box_borrow"
            && !(cfg
                .rust_include_paths
                .as_ref()
                .is_some_and(|files| !files.contains(self.path))
                && vuln_node.is_some_and(|call| {
                    crate::patterns::rust::box_borrow::uses_dropped_box(
                        call,
                        self.bytes,
                        cfg.rust_crate_scopes.as_deref().map(|s| (s, self.path)),
                    )
                }))
        {
            return None;
        }
        if meta.id == "rs.memory.int_to_ptr"
            && !(cfg
                .rust_include_paths
                .as_ref()
                .is_some_and(|paths| !paths.contains(self.path))
                && vuln_node.is_some_and(|cast| {
                    self.rust_parsed_addresses.matches(
                        cast,
                        self.bytes,
                        cfg.rust_crate_scopes
                            .as_deref()
                            .map(|scopes| (scopes, self.path)),
                        getter,
                    )
                }))
        {
            return None;
        }
        if meta.id == "rs.memory.raw_extent"
            && (!cfg
                .rust_include_paths
                .as_deref()
                .is_some_and(|files| !files.contains(self.path))
                || !vuln_node.is_some_and(|call| {
                    crate::patterns::rust::oversized_array_slice(
                        call,
                        self.bytes,
                        cfg.rust_crate_scopes.as_deref().map(|s| (s, self.path)),
                        &self.rust_bounds,
                    ) == Some(true)
                }))
        {
            return None;
        }
        if meta.id == "rs.memory.copy_nonoverlapping"
            && cfg
                .rust_include_paths
                .as_deref()
                .is_some_and(|files| !files.contains(self.path))
            && let Some(call) = vuln_node
            && crate::patterns::rust::bounded_array_copy(
                call,
                self.bytes,
                cfg.rust_crate_scopes.as_deref().map(|s| (s, self.path)),
                &self.rust_bounds,
            ) == Some(true)
        {
            return None;
        }
        if meta.id == "rs.memory.get_unchecked"
            && cfg
                .rust_include_paths
                .as_deref()
                .is_some_and(|files| !files.contains(self.path))
            && let Some(call) = vuln_node
            && self
                .rust_bounds
                .unchecked_index_is_bounded(call, self.bytes)
        {
            return None;
        }
        if meta.id == "rs.memory.uninit"
            && (!cfg
                .rust_include_paths
                .as_deref()
                .is_some_and(|files| !files.contains(self.path))
                || !vuln_node.is_some_and(|call| {
                    crate::patterns::rust::assumes_fresh_uninit(
                        call,
                        self.bytes,
                        cfg.rust_crate_scopes
                            .as_deref()
                            .map(|scopes| (scopes, self.path)),
                    )
                }))
        {
            return None;
        }
        if meta.id == "rs.memory.transmute"
            && let Some(call) = vuln_node
            && !crate::patterns::rust::standard_transmute_path(call, self.bytes)
        {
            return None;
        }
        // Layer N: Rust `as u8/i8/u16/i16` whose operand provably fits the
        // target (same-file `repr` enum variant, in-range literal or const,
        // masked value, bool, ASCII char).
        if meta.id == "rs.memory.narrow_cast"
            && self.lang_slug == "rust"
            && let Some(cast) = vuln_node.filter(|v| v.kind() == "type_cast_expression")
            && crate::patterns::rust_cast::is_provably_lossless_cast(cast, self.bytes)
        {
            return None;
        }
        // Layer I2: Ruby `send(name)` where `name` iterates a closed literal
        // set (`%w[a b].each { |n| obj.send(n) }`).
        if meta.id == "rb.reflection.send_dynamic"
            && self.lang_slug == "ruby"
            && vuln_node.is_some_and(|arg| is_ruby_send_closed_set_arg(arg, self.bytes))
        {
            return None;
        }
        // Layer J: JS/TS `setHeader('Access-Control-Allow-Origin', origin)`
        // where an allowlist test on `origin` guards the call, either as the
        // enclosing `if` (`if (ALLOWED.includes(origin)) ...`) or as an
        // earlier early exit (`if (!ALLOWED.has(origin)) return ...`).  Only
        // an admitted origin is echoed, which is the correct CORS setup.
        if matches!(
            meta.id,
            "js.config.cors_dynamic_origin" | "ts.config.cors_dynamic_origin"
        ) && is_js_allowlisted_origin_header(cap_node, self.bytes)
        {
            return None;
        }
        // Layer K: JS/TS `secure: false` outside a cookie options object.  The
        // key also configures mail transports (nodemailer's STARTTLS
        // `secure: false` on port 587), database clients and proxies, where it
        // says nothing about cookies.
        if matches!(
            meta.id,
            "js.config.insecure_session_secure" | "ts.config.insecure_session_secure"
        ) && !is_js_cookie_options_pair(cap_node, self.bytes)
        {
            return None;
        }
        // Layer L: JS/TS writes of a constant to `location` /
        // `document.cookie` (`window.location = '/'`, `document.cookie =
        // 'theme=dark'`).  Layer A only inspects call arguments; these
        // patterns match assignments.
        if matches!(
            meta.id,
            "js.xss.location_assign"
                | "ts.xss.location_assign"
                | "js.xss.cookie_write"
                | "ts.xss.cookie_write"
        ) && is_js_assignment_of_constant(cap_node)
        {
            return None;
        }
        // Layer M: JS/TS `{ error }` passed to a renderer where `error` is a
        // message string the handler wrote itself, not an `Error` object.
        if matches!(
            meta.id,
            "js.config.verbose_error_response" | "ts.config.verbose_error_response"
        ) && is_js_error_shorthand_a_message(cap_node, self.bytes)
        {
            return None;
        }
        // Layer J2: Java `execute(..)` / `Type.execute(..)` without an
        // instance receiver.  JDBC `execute*` runs on a Statement or
        // Connection, but a user helper of that name also wraps one, so the
        // call is kept when its concatenation visibly builds SQL and dropped
        // otherwise (CLI wrappers such as `Exec.execute("get " + url)`).
        if meta.id == "java.sqli.execute_concat"
            && self.lang_slug == "java"
            && let Some(call) = vuln_node.filter(|v| v.kind() == "method_invocation")
            && !java_execute_concat_may_be_sql(call, self.bytes)
        {
            return None;
        }
        #[cfg(feature = "dynamic")]
        // Layer J: Java `x.invoke(..)` that cannot be
        // `java.lang.reflect.Method.invoke`.  The query matches any call
        // named `invoke` with a receiver and an argument, which also picks
        // up user interfaces, builder DSLs, JMX and Mockito verifications.
        // A lambda in the first slot or a receiver declared as some other
        // type rules the reflective method out; an undeclared or computed
        // receiver stays flagged.
        if meta.id == "java.reflection.method_invoke"
            && self.lang_slug == "java"
            && let Some(call) = vuln_node.or_else(|| find_enclosing_call(cap_node))
            && !java_invoke_may_be_reflective(call, self.bytes)
        {
            return None;
        }

        #[cfg(not(feature = "dynamic"))]
        // Layer J: Java `x.invoke(..)` that cannot be
        // `java.lang.reflect.Method.invoke`.  The query matches any call
        // named `invoke` with a receiver and an argument, which also picks
        // up user interfaces, builder DSLs, JMX and Mockito verifications.
        // A lambda in the first slot or a receiver declared as some other
        // type rules the reflective method out; an undeclared or computed
        // receiver stays flagged.
        if meta.id == "java.reflection.method_invoke"
            && self.lang_slug == "java"
            && let Some(call) = vuln_node.or_else(|| find_enclosing_call(cap_node))
            && (!java_invoke_may_be_reflective(call, self.bytes)
                || java_invoke_target_named_by_literal(call, self.bytes, &self.java_method_locals))
        {
            return None;
        }

        #[cfg(not(feature = "dynamic"))]
        // Layer J3: Java `x.readObject()` whose receiver is declared as an
        // imported library reader that parses its own format (ASN.1, PEM,
        // JSON-P), not `java.io.ObjectInputStream`.
        if meta.id == "java.deser.readobject"
            && self.lang_slug == "java"
            && let Some(call) = vuln_node.filter(|v| v.kind() == "method_invocation")
            && java_readobject_receiver_is_format_reader(call, self.bytes, &self.java_reader_types)
        {
            return None;
        }

        let point = cap_node.start_position();
        Some(Diag {
            path: self.path.to_string_lossy().into_owned(),
            line: point.row + 1,
            col: point.column + 1,
            severity,
            id: meta.id.to_owned(),
            category: meta.reporting_category(),
            path_validated: false,
            guard_kind: None,
            message: Some(meta.description.to_owned()),
            labels: vec![],
            confidence: Some(meta.confidence),
            evidence: Some(Evidence {
                source: None,
                sink: Some(SpanEvidence {
                    path: self.path.to_string_lossy().into_owned(),
                    line: (point.row + 1) as u32,
                    col: (point.column + 1) as u32,
                    kind: "sink".into(),
                    snippet: None,
                }),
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
        })
    }
}

/// `NYX_DISABLE_QUERY_COMBINE=1` (or `true`) forces `run_ast_queries` onto the
/// legacy one-query-per-rule loop, for single-binary A/B of the combined-query
/// fast path. Cached: the env is read once per process.
fn query_combine_disabled() -> bool {
    use std::sync::OnceLock;
    static DISABLED: OnceLock<bool> = OnceLock::new();
    *DISABLED.get_or_init(|| {
        std::env::var("NYX_DISABLE_QUERY_COMBINE")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "on"))
            .unwrap_or(false)
    })
}
