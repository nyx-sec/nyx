mod common;

use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::AnalysisMode;
use std::path::PathBuf;
use std::sync::OnceLock;

fn auth_fixture_dir() -> PathBuf {
    PathBuf::from(env!("NYX_TEST_DATA_ROOT"))
        .join("tests")
        .join("fixtures")
        .join("auth_analysis")
}

fn scan_all_fixtures() -> &'static Vec<Diag> {
    static DIAGS: OnceLock<Vec<Diag>> = OnceLock::new();
    DIAGS.get_or_init(|| {
        let mut cfg = common::test_config(AnalysisMode::Full);
        cfg.scanner.verify = false;
        nyx_scanner::scan_no_index(&auth_fixture_dir(), &cfg).expect("scan should succeed")
    })
}

fn auth_diags_for(filename: &str) -> Vec<&'static Diag> {
    scan_all_fixtures()
        .iter()
        .filter(|d| {
            d.path.contains(filename)
                && (d.id.starts_with("js.auth.")
                    || d.id.starts_with("py.auth.")
                    || d.id.starts_with("rb.auth.")
                    || d.id.starts_with("go.auth.")
                    || d.id.starts_with("java.auth.")
                    || d.id.starts_with("rs.auth."))
        })
        .collect()
}

fn auth_ids_for(filename: &str) -> Vec<String> {
    auth_diags_for(filename)
        .iter()
        .map(|diag| diag.id.clone())
        .collect()
}

fn assert_has(filename: &str, rule_id: &str) {
    assert!(
        auth_diags_for(filename)
            .iter()
            .any(|diag| diag.id == rule_id),
        "Expected {rule_id} in {filename}.\n  Got: {:?}",
        auth_ids_for(filename)
    );
}

/// Sorted, de-duplicated lines of `rule_id` findings in `filename`.
fn lines_for(filename: &str, rule_id: &str) -> Vec<usize> {
    let mut lines: Vec<usize> = auth_diags_for(filename)
        .iter()
        .filter(|diag| diag.id == rule_id)
        .map(|diag| diag.line)
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

fn assert_lines(filename: &str, rule_id: &str, expected: &[usize]) {
    assert_eq!(
        lines_for(filename, rule_id),
        expected,
        "{rule_id} lines in {filename}.\n  Got: {:?}",
        auth_ids_for(filename)
    );
}

fn assert_absent(filename: &str, rule_id: &str) {
    assert!(
        auth_diags_for(filename)
            .iter()
            .all(|diag| diag.id != rule_id),
        "Did not expect {rule_id} in {filename}.\n  Got: {:?}",
        auth_ids_for(filename)
    );
}

fn assert_no_auth_diags_for(diags: &[Diag], filename: &str) {
    let matching: Vec<_> = diags
        .iter()
        .filter(|diag| {
            diag.path.contains(filename)
                && (diag.id.starts_with("js.auth.")
                    || diag.id.starts_with("py.auth.")
                    || diag.id.starts_with("rb.auth.")
                    || diag.id.starts_with("go.auth.")
                    || diag.id.starts_with("java.auth.")
                    || diag.id.starts_with("rs.auth."))
        })
        .map(|diag| diag.id.clone())
        .collect();
    assert!(
        matching.is_empty(),
        "Did not expect auth findings in {filename}.\n  Got: {:?}",
        matching
    );
}

#[test]
fn admin_route_missing_admin_check() {
    assert_has(
        "admin_route_missing.js",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "admin_route_clean.js",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn support_impersonation_requires_admin_guard() {
    assert_has(
        "support_impersonation_missing.js",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn debug_session_requires_admin_guard() {
    assert_has(
        "debug_session_missing.js",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn koa_admin_route_missing_admin_check() {
    assert_has(
        "koa_admin_route_missing.js",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn koa_admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "koa_admin_route_clean.js",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn fastify_admin_route_missing_admin_check() {
    assert_has(
        "fastify_admin_route_missing.js",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn fastify_admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "fastify_admin_route_clean.js",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn scoped_read_without_membership_check() {
    assert_has("scoped_read_missing.js", "js.auth.missing_ownership_check");
}

#[test]
fn scoped_write_without_membership_check() {
    assert_has("scoped_write_missing.js", "js.auth.missing_ownership_check");
}

#[test]
fn koa_scoped_read_without_membership_check() {
    assert_has(
        "koa_scoped_read_missing.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn koa_scoped_read_with_ownership_check_is_clean() {
    assert_absent(
        "koa_scoped_read_clean.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn fastify_scoped_write_without_membership_check() {
    assert_has(
        "fastify_scoped_write_missing.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn fastify_scoped_write_with_ownership_check_is_clean() {
    assert_absent(
        "fastify_scoped_write_clean.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn koa_route_registration_noise_is_clean() {
    assert!(auth_diags_for("koa_route_registration_noise.js").is_empty());
}

#[test]
fn fastify_route_registration_noise_is_clean() {
    assert!(auth_diags_for("fastify_route_registration_noise.js").is_empty());
}

#[test]
fn self_profile_read_is_clean() {
    assert_absent("self_profile_read.js", "js.auth.missing_ownership_check");
}

#[test]
fn self_profile_update_is_clean() {
    assert_absent("self_profile_update.js", "js.auth.missing_ownership_check");
    assert_absent("self_profile_update.js", "js.auth.stale_authorization");
}

#[test]
fn current_user_listing_is_clean() {
    assert_absent(
        "dashboard_self_listing.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn auth_helper_lookup_is_clean() {
    assert_absent("membership_helper.js", "js.auth.missing_ownership_check");
}

#[test]
fn delegated_service_read_is_clean() {
    assert_absent(
        "delegated_service_read.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn related_membership_check_covers_child_reads() {
    assert_absent(
        "related_membership_check.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn workspace_job_body_id_without_check() {
    assert_has(
        "workspace_job_missing.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn service_function_without_auth_context_or_check() {
    assert_has(
        "service_missing_context.js",
        "js.auth.missing_ownership_check",
    );
}

#[test]
fn service_function_with_ownership_check_is_clean() {
    assert_absent("service_with_check.js", "js.auth.missing_ownership_check");
}

#[test]
fn stale_session_backed_mutation() {
    assert_has("stale_session_mutation.js", "js.auth.stale_authorization");
}

#[test]
fn partial_batch_authorization_detected() {
    assert_has("partial_batch.js", "js.auth.partial_batch_authorization");
}

#[test]
fn token_flow_missing_expiry_check() {
    assert_has(
        "token_missing_expiry.js",
        "js.auth.token_override_without_validation",
    );
}

#[test]
fn token_flow_missing_recipient_check() {
    assert_has(
        "token_missing_recipient.js",
        "js.auth.token_override_without_validation",
    );
}

#[test]
fn token_flow_workspace_override_detected() {
    assert_has(
        "token_workspace_override.js",
        "js.auth.token_override_without_validation",
    );
}

#[test]
fn token_flow_role_override_detected() {
    assert_has(
        "token_role_override.js",
        "js.auth.token_override_without_validation",
    );
}

#[test]
fn clean_token_acceptance_is_clean() {
    assert_absent(
        "token_clean.js",
        "js.auth.token_override_without_validation",
    );
}

#[test]
fn partial_batch_with_full_collection_authorization_is_clean() {
    assert_absent(
        "partial_batch_full_check_clean.js",
        "js.auth.partial_batch_authorization",
    );
}

#[test]
fn typescript_auth_findings_use_javascript_prefix() {
    assert_has(
        "typed_admin_route_missing.ts",
        "js.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn flask_admin_route_missing_admin_check() {
    assert_has(
        "flask_admin_route_missing.py",
        "py.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn flask_admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "flask_admin_route_clean.py",
        "py.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn flask_scoped_write_without_membership_check() {
    assert_has(
        "flask_scoped_write_missing.py",
        "py.auth.missing_ownership_check",
    );
}

#[test]
fn flask_clean_token_acceptance_is_clean() {
    assert_absent(
        "flask_token_clean.py",
        "py.auth.token_override_without_validation",
    );
}

#[test]
fn django_view_admin_route_missing_admin_check() {
    assert_has(
        "django_view_admin_missing.py",
        "py.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn django_view_admin_route_with_permission_guard_is_clean() {
    assert_absent(
        "django_view_admin_clean.py",
        "py.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn django_scoped_read_without_membership_check() {
    assert_has(
        "django_scoped_read_missing.py",
        "py.auth.missing_ownership_check",
    );
}

#[test]
fn django_cbv_admin_route_with_permission_mixin_is_clean() {
    assert_absent(
        "django_cbv_admin_clean.py",
        "py.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn django_cbv_scoped_write_without_membership_check() {
    assert_has(
        "django_cbv_scoped_write_missing.py",
        "py.auth.missing_ownership_check",
    );
}

#[test]
fn django_partial_batch_authorization_detected() {
    assert_has(
        "django_partial_batch.py",
        "py.auth.partial_batch_authorization",
    );
}

#[test]
fn django_stale_session_backed_mutation() {
    assert_has(
        "django_stale_session_mutation.py",
        "py.auth.stale_authorization",
    );
}

#[test]
fn django_token_flow_missing_expiry_check() {
    assert_has(
        "django_token_missing_expiry.py",
        "py.auth.token_override_without_validation",
    );
}

#[test]
fn django_token_flow_missing_recipient_check() {
    assert_has(
        "django_token_missing_recipient.py",
        "py.auth.token_override_without_validation",
    );
}

#[test]
fn rails_admin_route_missing_admin_check() {
    assert_has(
        "rails_admin_route_missing.rb",
        "rb.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn rails_admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "rails_admin_route_clean.rb",
        "rb.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn rails_scoped_write_without_membership_check() {
    assert_has(
        "rails_scoped_write_missing.rb",
        "rb.auth.missing_ownership_check",
    );
}

#[test]
fn rails_clean_controller_action_with_before_action_auth_is_clean() {
    assert_absent(
        "rails_clean_before_action.rb",
        "rb.auth.missing_ownership_check",
    );
}

#[test]
fn rails_partial_batch_authorization_detected() {
    assert_has(
        "rails_partial_batch.rb",
        "rb.auth.partial_batch_authorization",
    );
}

#[test]
fn rails_stale_session_backed_mutation() {
    assert_has(
        "rails_stale_session_mutation.rb",
        "rb.auth.stale_authorization",
    );
}

#[test]
fn rails_token_flow_missing_expiry_check() {
    assert_has(
        "rails_token_missing_expiry.rb",
        "rb.auth.token_override_without_validation",
    );
}

#[test]
fn rails_clean_token_acceptance_is_clean() {
    assert_absent(
        "rails_token_clean.rb",
        "rb.auth.token_override_without_validation",
    );
}

#[test]
fn sinatra_admin_route_missing_admin_check() {
    assert_has(
        "sinatra_admin_route_missing.rb",
        "rb.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn sinatra_admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "sinatra_admin_route_clean.rb",
        "rb.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn sinatra_scoped_read_without_membership_check() {
    assert_has(
        "sinatra_scoped_read_missing.rb",
        "rb.auth.missing_ownership_check",
    );
}

#[test]
fn sinatra_scoped_read_with_membership_check_is_clean() {
    assert_absent(
        "sinatra_scoped_read_clean.rb",
        "rb.auth.missing_ownership_check",
    );
}

#[test]
fn sinatra_token_flow_missing_recipient_check() {
    assert_has(
        "sinatra_token_missing_recipient.rb",
        "rb.auth.token_override_without_validation",
    );
}

#[test]
fn gin_admin_route_missing_admin_check() {
    assert_has(
        "gin_admin_route_missing.go",
        "go.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn gin_scoped_write_with_ownership_check_is_clean() {
    assert_absent(
        "gin_scoped_write_clean.go",
        "go.auth.missing_ownership_check",
    );
}

#[test]
fn gin_stale_session_backed_mutation() {
    assert_has(
        "gin_stale_session_mutation.go",
        "go.auth.stale_authorization",
    );
}

#[test]
fn echo_admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "echo_admin_route_clean.go",
        "go.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn echo_partial_batch_authorization_detected() {
    assert_has(
        "echo_partial_batch.go",
        "go.auth.partial_batch_authorization",
    );
}

#[test]
fn echo_token_flow_missing_recipient_check() {
    assert_has(
        "echo_token_missing_recipient.go",
        "go.auth.token_override_without_validation",
    );
}

#[test]
fn spring_admin_route_missing_admin_check() {
    assert_has(
        "spring_admin_route_missing.java",
        "java.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn spring_admin_route_with_annotation_guard_is_clean() {
    assert_absent(
        "spring_admin_route_clean.java",
        "java.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn spring_scoped_read_without_membership_check() {
    assert_has(
        "spring_scoped_read_missing.java",
        "java.auth.missing_ownership_check",
    );
}

#[test]
fn axum_admin_route_missing_admin_check() {
    assert_has(
        "axum_admin_route_missing.rs",
        "rs.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn axum_admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "axum_admin_route_clean.rs",
        "rs.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn axum_partial_batch_authorization_detected() {
    assert_has(
        "axum_partial_batch.rs",
        "rs.auth.partial_batch_authorization",
    );
}

#[test]
fn actix_scoped_write_without_membership_check() {
    assert_has(
        "actix_scoped_write_missing.rs",
        "rs.auth.missing_ownership_check",
    );
}

#[test]
fn hashmap_local_noise_is_clean() {
    // std::collections method calls on locally-constructed
    // HashMap/HashSet bindings should not be treated as
    // authorization-relevant Read/Mutation operations.
    assert_absent("hashmap_local_noise.rs", "rs.auth.missing_ownership_check");
}

#[test]
fn row_ownership_equality_is_clean() {
    // `if owner_id != user.id { return ... }` is a row-level
    // ownership check, both the row-fetching call and any downstream
    // uses of the row's fields should be considered authorized.
    assert_absent(
        "row_ownership_equality.rs",
        "rs.auth.missing_ownership_check",
    );
}

#[test]
fn row_ownership_no_early_exit_flags() {
    // Regression guard: equality check without an early exit has no
    // effect, so the downstream mutation should still flag.
    assert_has(
        "row_ownership_no_early_exit.rs",
        "rs.auth.missing_ownership_check",
    );
}

#[test]
fn helper_scoped_params_is_clean() {
    // A library helper whose internal work is `result.insert(..)`
    // on a locally-constructed HashSet is not a sink, the call is
    // classified as non-sink because the receiver is the locally-bound
    // collection.
    assert_absent("helper_scoped_params.rs", "rs.auth.missing_ownership_check");
}

#[test]
fn self_scoped_user_is_clean() {
    // `let user = auth::require_auth(..).await?` binds the
    // authenticated caller, so `user.id` passed to a helper is self-
    // referential rather than a foreign scoped id.
    assert_absent("self_scoped_user.rs", "rs.auth.missing_ownership_check");
}

#[test]
fn true_positive_missing_check_flags() {
    // Positive control: an authenticated handler that deletes a doc
    // and publishes against a group without any ownership/membership
    // check, must still flag.
    assert_has(
        "true_positive_missing_check.rs",
        "rs.auth.missing_ownership_check",
    );
}

#[test]
fn helper_no_auth_lift_still_flags() {
    // Regression guard: a helper that doesn't auth-check its
    // parameter must NOT have a synthetic AuthCheck synthesised at
    // its call site.
    assert_has("helper_no_auth_lift.rs", "rs.auth.missing_ownership_check");
}

#[test]
fn transitive_helper_is_clean() {
    // `validate_target(&db, group_id, user.id)` is a helper that
    // internally calls `authz::require_group_member` against
    // `group_id`. Helper-summary lifting should synthesise an
    // AuthCheck at the handler's call site covering `group_id`, so
    // the subsequent `db.exec("INSERT INTO comments …", &[group_id])`
    // MUST NOT flag.
    assert_absent("transitive_helper.rs", "rs.auth.missing_ownership_check");
}

#[test]
fn cross_file_helper_is_clean() {
    // `require_owner(&user, &row)` is declared in
    // `cross_file_helper_authz.rs` and called from
    // `cross_file_helper_handler.rs`. Cross-file helper-summary
    // lifting must synthesise an AuthCheck at the handler's call
    // site covering `row`, so the downstream `db.update(..)` must
    // NOT flag as `rs.auth.missing_ownership_check`.
    assert_absent(
        "cross_file_helper_handler.rs",
        "rs.auth.missing_ownership_check",
    );
    // The helper itself is a free function returning `Result<(), ()>`;
    // it performs no sensitive operation and should produce no auth
    // findings.
    assert_absent(
        "cross_file_helper_authz.rs",
        "rs.auth.missing_ownership_check",
    );
}

#[test]
fn sql_no_acl_join_flags() {
    // Regression guard: a JOIN against a non-ACL table (`audit_log`,
    // not in the configured ACL list) does NOT prove caller ownership
    // even when the WHERE clause names `user_id`.  The downstream
    // realtime publish must still flag.
    assert_has(
        "sql_no_acl_join_flags.rs",
        "rs.auth.missing_ownership_check",
    );
}

#[test]
fn sql_join_acl_is_clean() {
    // A SELECT that JOINs through the configured `group_members`
    // ACL table and pins rows via `WHERE gm.user_id = ?1` is auth-gated.
    // Downstream uses of the returned columns (`group_id` here) are
    // covered by the synthesised SQL `AuthCheck`, so the realtime
    // publish call MUST NOT flag.
    assert_absent("sql_join_acl.rs", "rs.auth.missing_ownership_check");
}

#[test]
fn db_connection_type_inferred_is_clean() {
    // `let conn = rusqlite::Connection::open(..).unwrap();` is
    // inferred as a `DatabaseConnection` via SSA `constructor_type`
    // (through `peel_identity_suffix`).  The handler logs the caller's
    // own id; no foreign scoped id reaches the sink, so the ownership
    // gate has nothing to flag, the type-facts refinement must not
    // introduce a false positive here.
    assert_absent(
        "db_connection_type_inferred.rs",
        "rs.auth.missing_ownership_check",
    );
}

#[test]
fn actix_admin_route_with_admin_guard_is_clean() {
    assert_absent(
        "actix_admin_route_clean.rs",
        "rs.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn rocket_admin_route_with_guard_is_clean() {
    assert_absent(
        "rocket_admin_route_clean.rs",
        "rs.auth.admin_route_missing_admin_check",
    );
}

#[test]
fn rocket_stale_session_backed_mutation() {
    assert_has(
        "rocket_stale_session_mutation.rs",
        "rs.auth.stale_authorization",
    );
}

#[test]
fn rocket_token_flow_missing_recipient_check() {
    assert_has(
        "rocket_token_missing_recipient.rs",
        "rs.auth.token_override_without_validation",
    );
}

#[test]
fn generic_admin_route_check_is_consistent_across_languages() {
    for (filename, rule_id) in [
        (
            "admin_route_missing.js",
            "js.auth.admin_route_missing_admin_check",
        ),
        (
            "flask_admin_route_missing.py",
            "py.auth.admin_route_missing_admin_check",
        ),
        (
            "rails_admin_route_missing.rb",
            "rb.auth.admin_route_missing_admin_check",
        ),
        (
            "gin_admin_route_missing.go",
            "go.auth.admin_route_missing_admin_check",
        ),
        (
            "spring_admin_route_missing.java",
            "java.auth.admin_route_missing_admin_check",
        ),
        (
            "axum_admin_route_missing.rs",
            "rs.auth.admin_route_missing_admin_check",
        ),
    ] {
        assert_has(filename, rule_id);
    }
}

#[test]
fn generic_ownership_check_is_consistent_across_languages() {
    for (filename, rule_id) in [
        ("scoped_write_missing.js", "js.auth.missing_ownership_check"),
        (
            "django_scoped_read_missing.py",
            "py.auth.missing_ownership_check",
        ),
        (
            "rails_scoped_write_missing.rb",
            "rb.auth.missing_ownership_check",
        ),
        (
            "spring_scoped_read_missing.java",
            "java.auth.missing_ownership_check",
        ),
        (
            "actix_scoped_write_missing.rs",
            "rs.auth.missing_ownership_check",
        ),
    ] {
        assert_has(filename, rule_id);
    }
}

#[test]
fn auth_analysis_runs_in_ast_mode() {
    let cfg = common::test_config(AnalysisMode::Ast);
    let diags = nyx_scanner::scan_no_index(&auth_fixture_dir(), &cfg).expect("scan should succeed");
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("scoped_write_missing.js")
                && diag.id == "js.auth.missing_ownership_check"
        }),
        "expected AST mode to emit js.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("koa_scoped_read_missing.js")
                && diag.id == "js.auth.missing_ownership_check"
        }),
        "expected AST mode to emit Koa js.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("fastify_scoped_write_missing.js")
                && diag.id == "js.auth.missing_ownership_check"
        }),
        "expected AST mode to emit Fastify js.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("flask_scoped_write_missing.py")
                && diag.id == "py.auth.missing_ownership_check"
        }),
        "expected AST mode to emit Flask py.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("django_cbv_scoped_write_missing.py")
                && diag.id == "py.auth.missing_ownership_check"
        }),
        "expected AST mode to emit Django py.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("rails_scoped_write_missing.rb")
                && diag.id == "rb.auth.missing_ownership_check"
        }),
        "expected AST mode to emit Rails rb.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("sinatra_scoped_read_missing.rb")
                && diag.id == "rb.auth.missing_ownership_check"
        }),
        "expected AST mode to emit Sinatra rb.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("gin_admin_route_missing.go")
                && diag.id == "go.auth.admin_route_missing_admin_check"
        }),
        "expected AST mode to emit Gin go.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("echo_partial_batch.go")
                && diag.id == "go.auth.partial_batch_authorization"
        }),
        "expected AST mode to emit Echo go.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("spring_scoped_read_missing.java")
                && diag.id == "java.auth.missing_ownership_check"
        }),
        "expected AST mode to emit Spring java.auth findings"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.path.contains("actix_scoped_write_missing.rs")
                && diag.id == "rs.auth.missing_ownership_check"
        }),
        "expected AST mode to emit Rust rs.auth findings"
    );
}

#[test]
fn auth_analysis_does_not_run_in_cfg_mode() {
    let cfg = common::test_config(AnalysisMode::Cfg);
    let diags = nyx_scanner::scan_no_index(&auth_fixture_dir(), &cfg).expect("scan should succeed");
    assert!(
        diags.iter().all(|diag| !diag.id.starts_with("js.auth.")),
        "CFG mode should not emit js.auth findings"
    );
    assert!(
        diags.iter().all(|diag| !diag.id.starts_with("py.auth.")),
        "CFG mode should not emit py.auth findings"
    );
    assert!(
        diags.iter().all(|diag| !diag.id.starts_with("rb.auth.")),
        "CFG mode should not emit rb.auth findings"
    );
    assert!(
        diags.iter().all(|diag| !diag.id.starts_with("go.auth.")),
        "CFG mode should not emit go.auth findings"
    );
    assert!(
        diags.iter().all(|diag| !diag.id.starts_with("java.auth.")),
        "CFG mode should not emit java.auth findings"
    );
    assert!(
        diags.iter().all(|diag| !diag.id.starts_with("rs.auth.")),
        "CFG mode should not emit rs.auth findings"
    );
    // Per-file checks: CFG mode must not produce any *.auth.* finding on
    // each fixture file. We filter by id prefix (not path-only) so that
    // genuine taint flows the engine catches in CFG mode (e.g.
    // `ctx.body = { project }` data exfil after a query) don't trip the
    // assertion. The earlier global asserts above already cover the auth
    // rule prefixes; these per-file checks pin the intent that auth
    // analysis is fully gated on AST mode.
    let auth_in_file = |needle: &str| {
        diags
            .iter()
            .any(|d| d.path.contains(needle) && d.id.contains(".auth."))
    };
    assert!(
        !auth_in_file("koa_scoped_read_missing.js"),
        "CFG mode should not emit Koa auth-analysis findings"
    );
    assert!(
        !auth_in_file("fastify_scoped_write_missing.js"),
        "CFG mode should not emit Fastify auth-analysis findings"
    );
    assert!(
        !auth_in_file("flask_scoped_write_missing.py"),
        "CFG mode should not emit Flask auth-analysis findings"
    );
    assert!(
        !auth_in_file("django_cbv_scoped_write_missing.py"),
        "CFG mode should not emit Django auth-analysis findings"
    );
    assert!(
        !auth_in_file("rails_scoped_write_missing.rb"),
        "CFG mode should not emit Rails auth-analysis findings"
    );
    assert!(
        !auth_in_file("sinatra_scoped_read_missing.rb"),
        "CFG mode should not emit Sinatra auth-analysis findings"
    );
    assert!(
        !auth_in_file("gin_admin_route_missing.go"),
        "CFG mode should not emit Gin auth-analysis findings"
    );
    assert!(
        !auth_in_file("echo_partial_batch.go"),
        "CFG mode should not emit Echo auth-analysis findings"
    );
    assert!(
        !auth_in_file("spring_scoped_read_missing.java"),
        "CFG mode should not emit Spring auth-analysis findings"
    );
    assert!(
        !auth_in_file("actix_scoped_write_missing.rs"),
        "CFG mode should not emit Rust auth-analysis findings"
    );
}

/// Real-repo precision (2026-04-27, JS slice 2): TRPC handler
/// Options-typed parameter exempts `ctx.user.<id-like>` subjects from
/// `js.auth.missing_ownership_check` via the dynamic
/// `self_scoped_session_bases` set.
#[test]
fn trpc_ctx_user_options_does_not_flag() {
    assert_absent(
        "trpc_ctx_user_options.ts",
        "js.auth.missing_ownership_check",
    );
}

/// Real-repo precision (2026-04-27, JS slice 2): destructured
/// `const { user } = ctx.session` recognises the local as
/// self-actor; `user.id` does not flag.
#[test]
fn destructured_session_user_does_not_flag() {
    assert_absent(
        "destructured_session_user.ts",
        "js.auth.missing_ownership_check",
    );
}

/// Real-repo precision (2026-04-27, hugo follow-up): a Go method's
/// own receiver (`func (c *Cache) ...`) seeds `non_sink_vars`, so
/// `c.foo(...)` and `c.field.bar(...)` route through
/// `SinkClass::InMemoryLocal` and don't fire missing-ownership.
#[test]
fn go_self_method_receiver_does_not_flag() {
    assert_absent(
        "go_self_method_receiver.go",
        "go.auth.missing_ownership_check",
    );
}

/// A net/http handler's `r *http.Request` formal is user-input evidence by
/// its declared type; the name `r` is not on the Go request-name allow-list.
#[test]
fn go_request_typed_param_opens_ownership_rule() {
    assert_has(
        "go_nethttp_request_typed_idor.go",
        "go.auth.missing_ownership_check",
    );
}

/// The type, not the name, carries the evidence: an `r *bufio.Reader`
/// helper stays closed.
#[test]
fn go_non_request_param_named_r_does_not_flag() {
    assert_absent(
        "go_reader_named_r_clean.go",
        "go.auth.missing_ownership_check",
    );
}

#[test]
fn auth_analysis_does_not_run_in_taint_mode() {
    let cfg = common::test_config(AnalysisMode::Taint);
    let diags = nyx_scanner::scan_no_index(&auth_fixture_dir(), &cfg).expect("scan should succeed");
    for filename in [
        "admin_route_missing.js",
        "typed_admin_route_missing.ts",
        "flask_admin_route_missing.py",
        "rails_admin_route_missing.rb",
        "gin_admin_route_missing.go",
        "spring_admin_route_missing.java",
        "axum_admin_route_missing.rs",
    ] {
        assert_no_auth_diags_for(&diags, filename);
    }
}

/// Go request-context scope and actor chains (`ctx.Repo.Repository.ID`,
/// `ctx.Doer.ID`, a co-passed scope id) are not foreign ids.
#[test]
fn go_request_context_scope_does_not_flag() {
    assert_absent("go_ctx_scope_clean.go", "go.auth.missing_ownership_check");
}

#[test]
fn go_unscoped_lookup_by_request_id_still_flags() {
    let lines: Vec<usize> = auth_diags_for("go_ctx_unscoped_missing.go")
        .iter()
        .filter(|d| d.id == "go.auth.missing_ownership_check")
        .map(|d| d.line)
        .collect();
    assert_eq!(lines, vec![15, 21], "got {lines:?}");
}

/// In-memory sets, atomics, url.Values, request header and form accessors,
/// stdlib slice helpers and route registrations are not data-layer sinks.
#[test]
fn go_in_memory_values_do_not_flag() {
    assert_absent(
        "go_in_memory_values_clean.go",
        "go.auth.missing_ownership_check",
    );
}

/// `Get`, `Query` and `Param` on a cache, a response header or an ORM do not
/// open a helper as a request entry point.
#[test]
fn go_non_request_accessors_do_not_open_a_helper() {
    assert_absent(
        "go_non_request_accessors_clean.go",
        "go.auth.missing_ownership_check",
    );
}

#[test]
fn go_request_accessors_on_the_request_still_flag() {
    let lines: Vec<usize> = auth_diags_for("go_gin_param_delete_missing.go")
        .iter()
        .filter(|d| d.id == "go.auth.missing_ownership_check")
        .map(|d| d.line)
        .collect();
    assert_eq!(lines, vec![14, 21], "got {lines:?}");
}

#[test]
fn go_package_level_symbols_do_not_flag() {
    assert_absent(
        "go_package_symbols_clean.go",
        "go.auth.missing_ownership_check",
    );
}

#[test]
fn go_shadowed_package_names_still_flag() {
    let lines: Vec<usize> = auth_diags_for("go_package_symbols_shadowed_missing.go")
        .iter()
        .filter(|d| d.id == "go.auth.missing_ownership_check")
        .map(|d| d.line)
        .collect();
    assert_eq!(lines, vec![11, 16], "got {lines:?}");
}

#[test]
fn go_named_id_type_helpers_do_not_flag() {
    assert_absent(
        "go_named_id_helpers_clean.go",
        "go.auth.missing_ownership_check",
    );
}

#[test]
fn go_fetch_then_authorize_does_not_flag() {
    assert_absent(
        "go_fetch_then_authorize_clean.go",
        "go.auth.missing_ownership_check",
    );
}

#[test]
fn go_fetch_without_authorize_still_flags() {
    assert_has(
        "go_fetch_without_authorize_missing.go",
        "go.auth.missing_ownership_check",
    );
}

/// Words that merely end in "id" are not identifiers.
#[test]
fn id_like_words_do_not_flag() {
    assert_absent("idlike_words_clean.py", "py.auth.missing_ownership_check");
}

#[test]
fn real_id_params_still_flag() {
    assert_has(
        "idlike_real_id_missing.py",
        "py.auth.missing_ownership_check",
    );
}

// --- Token lookups match their receiver ------------------------------------

/// `Document.objects.get(id=doc_id)` is an ORM read, not an invitation lookup.
#[test]
fn python_orm_get_is_an_ownership_read() {
    assert_lines(
        "py_orm_get_missing.py",
        "py.auth.missing_ownership_check",
        &[7],
    );
    assert_absent(
        "py_orm_get_missing.py",
        "py.auth.token_override_without_validation",
    );
}

/// `request.json.get("title")` reads a dictionary.
#[test]
fn python_request_json_get_is_not_a_token_lookup() {
    assert_no_auth_diags_for(scan_all_fixtures(), "py_plain_get_not_token_lookup.py");
}

#[test]
fn ruby_find_by_is_an_ownership_read_not_a_token_lookup() {
    assert_lines(
        "rb_find_by_missing.rb",
        "rb.auth.missing_ownership_check",
        &[3, 8],
    );
    assert_absent(
        "rb_find_by_missing.rb",
        "rb.auth.token_override_without_validation",
    );
}

// --- Actor identity ---------------------------------------------------------

#[test]
fn rails_current_user_scoping_is_clean() {
    assert_no_auth_diags_for(scan_all_fixtures(), "rb_current_user_scoped_clean.rb");
}

#[test]
fn rails_foreign_user_id_still_flags() {
    assert_lines(
        "rb_foreign_user_id_missing.rb",
        "rb.auth.missing_ownership_check",
        &[5, 9],
    );
}

#[test]
fn flask_login_current_user_forms_are_clean() {
    assert_no_auth_diags_for(scan_all_fixtures(), "py_flask_login_actor_clean.py");
}

#[test]
fn flask_query_without_the_caller_still_flags() {
    assert_has(
        "py_flask_login_foreign_missing.py",
        "py.auth.missing_ownership_check",
    );
}

#[test]
fn django_request_user_object_and_association_are_clean() {
    assert_no_auth_diags_for(scan_all_fixtures(), "py_django_request_user_clean.py");
}

#[test]
fn express_req_user_object_is_clean() {
    assert_no_auth_diags_for(scan_all_fixtures(), "js_req_user_object_clean.js");
}

/// `ownerId: req.query.ownerId` is chosen by the caller, so it pins nothing.
#[test]
fn request_supplied_owner_id_is_not_the_actor() {
    assert_lines(
        "js_request_owner_id_missing.js",
        "js.auth.missing_ownership_check",
        &[5, 10],
    );
    assert_no_auth_diags_for(scan_all_fixtures(), "js_session_owner_id_clean.js");
}

// --- Rails filter options ---------------------------------------------------

#[test]
fn rails_only_percent_i_guards_only_the_listed_actions() {
    assert_lines(
        "rails_only_percent_i_missing.rb",
        "rb.auth.missing_ownership_check",
        &[10],
    );
}

#[test]
fn rails_except_percent_i_guards_the_other_actions() {
    assert_no_auth_diags_for(scan_all_fixtures(), "rails_except_percent_i_clean.rb");
}

#[test]
fn rails_skip_before_action_only_unguards_the_listed_actions() {
    assert_lines(
        "rails_skip_only_percent_i.rb",
        "rb.auth.missing_ownership_check",
        &[11],
    );
}

#[test]
fn rails_cancan_macros_authorize_the_actions_they_cover() {
    assert_lines(
        "rails_cancan_macros.rb",
        "rb.auth.missing_ownership_check",
        &[10],
    );
    assert_no_auth_diags_for(scan_all_fixtures(), "rails_load_and_authorize_clean.rb");
}

/// `authorize_resource` does not load the record, so CanCanCan authorizes the
/// class and the row found by the action is not covered.
#[test]
fn rails_authorize_resource_does_not_authorize_the_row() {
    assert_lines(
        "rails_authorize_resource_class_only_missing.rb",
        "rb.auth.missing_ownership_check",
        &[5],
    );
}

#[test]
fn rails_policy_scope_read_is_owner_scoped() {
    assert_no_auth_diags_for(scan_all_fixtures(), "rails_policy_scope_clean.rb");
}

// --- Django decorators and class views --------------------------------------

#[test]
fn django_view_decorators_apply_without_a_path_in_the_file() {
    assert_no_auth_diags_for(scan_all_fixtures(), "django_decorated_views_clean.py");
}

#[test]
fn django_login_only_decorator_still_flags_a_foreign_id() {
    assert_lines(
        "django_login_only_view_missing.py",
        "py.auth.missing_ownership_check",
        &[9],
    );
}

#[test]
fn drf_views_without_permissions_are_analysed() {
    assert_lines(
        "drf_apiview_missing.py",
        "py.auth.missing_ownership_check",
        &[10, 16],
    );
}

#[test]
fn drf_object_permission_classes_authorize_the_view() {
    assert_no_auth_diags_for(scan_all_fixtures(), "drf_permission_classes_clean.py");
}

#[test]
fn drf_login_only_permission_classes_still_flag() {
    assert_lines(
        "drf_login_only_permission_classes_missing.py",
        "py.auth.missing_ownership_check",
        &[12],
    );
}

// --- axum and actix-web route builders --------------------------------------

#[test]
fn axum_route_layer_covers_the_routes_before_it() {
    assert_no_auth_diags_for(scan_all_fixtures(), "axum_route_layer_clean.rs");
}

#[test]
fn axum_route_added_after_a_layer_is_not_covered() {
    assert_lines(
        "axum_route_added_after_layer_missing.rs",
        "rs.auth.missing_ownership_check",
        &[15],
    );
}

#[test]
fn axum_layer_before_any_route_covers_nothing() {
    assert_lines(
        "axum_layer_before_route_missing.rs",
        "rs.auth.missing_ownership_check",
        &[11],
    );
}

#[test]
fn axum_method_router_layer_covers_its_handler() {
    assert_no_auth_diags_for(scan_all_fixtures(), "axum_method_router_layer_clean.rs");
}

#[test]
fn actix_to_route_registers_the_handler() {
    assert_lines(
        "actix_to_route_missing.rs",
        "rs.auth.missing_ownership_check",
        &[5],
    );
}

#[test]
fn actix_wrap_covers_the_routes_of_its_scope() {
    assert_no_auth_diags_for(scan_all_fixtures(), "actix_wrap_owner_clean.rs");
    assert_no_auth_diags_for(scan_all_fixtures(), "actix_wrap_admin_scope_clean.rs");
}

#[test]
fn actix_login_only_wrap_is_neither_ownership_nor_admin() {
    assert_lines(
        "actix_login_only_wrap_missing.rs",
        "rs.auth.missing_ownership_check",
        &[7],
    );
    assert_has(
        "actix_login_only_admin_scope_missing.rs",
        "rs.auth.admin_route_missing_admin_check",
    );
}

// --- Role guards ------------------------------------------------------------

#[test]
fn spring_multi_line_pre_authorize_is_read() {
    assert_lines(
        "SpringMultilineAnnotations.java",
        "java.auth.missing_ownership_check",
        &[36],
    );
}

#[test]
fn spring_has_any_role_with_an_admin_role_authorizes() {
    assert_lines(
        "SpringHasAnyRole.java",
        "java.auth.missing_ownership_check",
        &[26, 32, 38],
    );
}

#[test]
fn spring_has_any_role_decides_the_admin_route_rule() {
    assert_lines(
        "SpringAdminPathHasAnyRole.java",
        "java.auth.admin_route_missing_admin_check",
        &[11, 23],
    );
}

#[test]
fn js_role_middleware_naming_an_admin_role_is_an_admin_guard() {
    assert_no_auth_diags_for(scan_all_fixtures(), "js_role_middleware_admin_clean.js");
    assert_lines(
        "js_role_middleware_non_admin_missing.js",
        "js.auth.admin_route_missing_admin_check",
        &[4, 8, 12],
    );
}

/// A database/sql `Exec` with a literal `DELETE` is a mutation by its SQL
/// verb; the row is picked by the request path alone.
#[test]
fn go_sql_exec_delete_by_request_id_flags() {
    assert_has(
        "go_sql_exec_delete_missing.go",
        "go.auth.missing_ownership_check",
    );
}

/// The caller read from the session table fills an owner filter bind of
/// the `DELETE`, so the row is the caller's own.
#[test]
fn go_sql_exec_owner_pinned_by_session_actor_is_clean() {
    assert_absent(
        "go_sql_exec_owner_pinned_clean.go",
        "go.auth.missing_ownership_check",
    );
    assert_absent(
        "go_sql_exec_owner_pinned_clean.go",
        "go.auth.token_override_without_validation",
    );
}

/// The caller id bound into `SET owner_id = ?` is stored data, not a row
/// filter: the `UPDATE` still picks the row by the request id alone.
#[test]
fn go_sql_update_actor_in_set_only_flags() {
    assert_has(
        "go_sql_update_owner_in_set_missing.go",
        "go.auth.missing_ownership_check",
    );
}

/// A role scanned through the session lookup and compared with `"admin"`
/// before an early return guards the rest of the handler.
#[test]
fn go_sql_session_role_guard_is_clean() {
    assert_absent(
        "go_sql_session_role_guard_clean.go",
        "go.auth.missing_ownership_check",
    );
}

/// An inline handler passed to a same-file wrapper that only calls it after
/// a role check runs behind that check.
#[test]
fn go_sql_admin_wrapper_closure_is_clean() {
    assert_absent(
        "go_sql_admin_wrapper_clean.go",
        "go.auth.missing_ownership_check",
    );
}

/// A reset-token lookup that reads no expiry, followed by a password
/// write, overrides the account on a stale token.
#[test]
fn go_sql_reset_token_without_expiry_flags() {
    assert_has(
        "go_sql_reset_token_unchecked.go",
        "go.auth.token_override_without_validation",
    );
}

/// The expiry predicate in the lookup SQL is the expiry check.
#[test]
fn go_sql_reset_token_with_sql_expiry_is_clean() {
    assert_absent(
        "go_sql_reset_token_expiry_clean.go",
        "go.auth.token_override_without_validation",
    );
    assert_absent(
        "go_sql_reset_token_expiry_clean.go",
        "go.auth.missing_ownership_check",
    );
}

/// An `INSERT` creates a row instead of picking one, and a write keyed by
/// the session credential reaches only the caller's session.
#[test]
fn go_sql_insert_and_session_keyed_write_are_clean() {
    assert_absent(
        "go_sql_insert_and_session_write_clean.go",
        "go.auth.missing_ownership_check",
    );
}

/// A local function value named like the gated wrapper shadows it, so the
/// inline handler runs without the role check.
#[test]
fn go_sql_shadowed_admin_wrapper_flags() {
    assert_has(
        "go_sql_admin_wrapper_shadowed_missing.go",
        "go.auth.missing_ownership_check",
    );
}

/// A wrapper that also registers the handler on its own route lets it run
/// without the role check.
#[test]
fn go_sql_leaking_admin_wrapper_flags() {
    assert_has(
        "go_sql_admin_wrapper_leaks_handler_missing.go",
        "go.auth.missing_ownership_check",
    );
}

/// `caller != id` with an early return pins the request id to the caller.
#[test]
fn go_sql_actor_equality_guard_is_clean() {
    assert_absent(
        "go_sql_actor_equality_guard_clean.go",
        "go.auth.missing_ownership_check",
    );
}

/// The same comparison inside a method branch does not guard the write
/// that follows the branch.
#[test]
fn go_sql_nested_actor_equality_guard_flags() {
    assert_has(
        "go_sql_actor_equality_guard_nested_missing.go",
        "go.auth.missing_ownership_check",
    );
}

/// An owner column scanned by the row id and compared with the caller
/// guards the later write on that id.  The lookup ran before the guard and
/// keeps its own verdict.
#[test]
fn go_sql_owner_column_guard_covers_delete() {
    let lines = lines_for(
        "go_sql_owner_column_guard_clean.go",
        "go.auth.missing_ownership_check",
    );
    assert!(!lines.contains(&28), "DELETE reported: {lines:?}");
}

/// An owner column overwritten from the request before the guard says
/// nothing about the board row.
#[test]
fn go_sql_owner_column_overwritten_flags() {
    assert!(
        lines_for(
            "go_sql_owner_column_reassigned_missing.go",
            "go.auth.missing_ownership_check",
        )
        .contains(&28)
    );
}

/// A membership lookup keyed by the caller and the request id, whose miss
/// returns early, authorises the request id.
#[test]
fn go_sql_membership_lookup_gate_is_clean() {
    assert_absent(
        "go_sql_membership_gate_clean.go",
        "go.auth.missing_ownership_check",
    );
}

/// The same lookup read through a scanned count tested against zero.
#[test]
fn go_sql_membership_count_gate_is_clean() {
    assert_absent(
        "go_sql_membership_count_gate_clean.go",
        "go.auth.missing_ownership_check",
    );
}

/// A caller bind joined to the row filter with `OR` pins nothing: the
/// `DELETE` reaches any row by its id.
#[test]
fn go_sql_actor_bind_under_or_flags() {
    assert_has(
        "go_sql_exec_or_pin_missing.go",
        "go.auth.missing_ownership_check",
    );
}

/// A membership lookup whose error is overwritten before the test guards
/// nothing.
#[test]
fn go_sql_untested_membership_lookup_flags() {
    assert_has(
        "go_sql_membership_untested_missing.go",
        "go.auth.missing_ownership_check",
    );
}

/// Rust: a local bound by a session helper is the caller's id, so passing it
/// beside the requested id scopes the lookup.
#[test]
fn rust_session_actor_co_subject_is_clean() {
    assert_absent(
        "rs_session_actor_co_subject_clean.rs",
        "rs.auth.missing_ownership_check",
    );
}

/// The helper always returns None, and that match arm leaves the handler.
#[test]
fn rust_none_match_returns_before_lookup() {
    assert_absent(
        "rs_jwt_actor_co_subject_clean.rs",
        "rs.auth.missing_ownership_check",
    );
}

/// Rust: a local from a helper that does not read the session or a
/// credential scopes nothing.
#[test]
fn rust_unrelated_co_subject_flags() {
    assert_lines(
        "rs_unrelated_co_subject_missing.rs",
        "rs.auth.missing_ownership_check",
        &[43],
    );
}

/// Rust: a session id shadowed by a request value before the call is not
/// the caller's id at the call.
#[test]
fn rust_shadowed_session_actor_flags() {
    assert_lines(
        "rs_session_actor_shadowed_missing.rs",
        "rs.auth.missing_ownership_check",
        &[44],
    );
}

/// Rust: an owner comparison that leaves on a mismatch, placed after the
/// fetch and before any use of the row, authorises the fetch.
#[test]
fn rust_owner_guard_after_fetch_is_clean() {
    assert_absent(
        "rs_owner_guard_after_fetch_clean.rs",
        "rs.auth.missing_ownership_check",
    );
}

/// Rust: a comparison whose mismatch branch falls through guards nothing.
#[test]
fn rust_owner_guard_without_exit_flags() {
    assert_lines(
        "rs_owner_guard_no_exit_missing.rs",
        "rs.auth.missing_ownership_check",
        &[43],
    );
}

/// Rust: comparing a field that does not name the owner guards nothing.
#[test]
fn rust_owner_guard_on_wrong_field_flags() {
    assert_lines(
        "rs_owner_guard_wrong_field_missing.rs",
        "rs.auth.missing_ownership_check",
        &[43],
    );
}

/// Rust: `owner == caller || true` passes for everyone.
#[test]
fn rust_owner_guard_with_tautology_flags() {
    assert_lines(
        "rs_owner_guard_tautology_missing.rs",
        "rs.auth.missing_ownership_check",
        &[43],
    );
}

/// Rust: a guard that runs after the row may already have been returned does
/// not authorise the fetch.
#[test]
fn rust_owner_guard_after_return_flags() {
    assert_lines(
        "rs_owner_guard_after_return_missing.rs",
        "rs.auth.missing_ownership_check",
        &[43],
    );
}

/// Rust: the guard authorises the fetch it dominates, but not a delete that
/// ran before it.
#[test]
fn rust_owner_guard_after_delete_flags_the_delete() {
    assert_lines(
        "rs_owner_guard_after_delete_missing.rs",
        "rs.auth.missing_ownership_check",
        &[47],
    );
}

/// Rust: an operation in a branch a constant `const` condition never takes
/// is dead.
#[test]
fn rust_const_item_false_branch_is_clean() {
    assert_absent(
        "rs_const_false_branch_clean.rs",
        "rs.auth.missing_ownership_check",
    );
}

/// Rust: the same for an immutable local bound once to a constant.
#[test]
fn rust_const_local_false_branch_is_clean() {
    assert_absent(
        "rs_const_local_branch_clean.rs",
        "rs.auth.missing_ownership_check",
    );
}

/// Rust: `cfg!(debug_assertions)` differs between builds, so the branch is
/// live.
#[test]
fn rust_debug_flag_branch_flags() {
    assert_lines(
        "rs_debug_flag_branch_missing.rs",
        "rs.auth.missing_ownership_check",
        &[44],
    );
}

/// Rust: a flag read from the environment is not a constant.
#[test]
fn rust_env_flag_branch_flags() {
    assert_lines(
        "rs_env_flag_branch_missing.rs",
        "rs.auth.missing_ownership_check",
        &[45],
    );
}

/// Rust: an `if .. else if ..` chain whose every branch tests a party field
/// of the row against the caller, and whose final `else` leaves, authorises
/// the fetch.
#[test]
fn rust_owner_guard_party_chain_is_clean() {
    assert_absent(
        "rs_owner_guard_party_chain_clean.rs",
        "rs.auth.missing_ownership_check",
    );
}

/// Rust: one branch of the chain that does not test the caller lets anyone
/// through.
#[test]
fn rust_owner_guard_open_chain_flags() {
    assert_lines(
        "rs_owner_guard_open_chain_missing.rs",
        "rs.auth.missing_ownership_check",
        &[44],
    );
}

#[test]
fn rust_owner_proofs_require_authenticated_values_and_lexical_control_flow() {
    let rule = "rs.auth.missing_ownership_check";
    for fixture in [
        "rs_owner_fixed_account.rs",
        "rs_owner_converted_account.rs",
        "rs_owner_input_helper.rs",
        "rs_owner_shadowed_constant.rs",
        "rs_owner_shadowed_callable.rs",
        "rs_owner_macro_fallthrough.rs",
        "rs_owner_application_exit.rs",
        "rs_owner_call_operand.rs",
        "rs_owner_live_let_scope.rs",
        "rs_owner_wrong_projection.rs",
        "rs_owner_column_lookalike.rs",
        "rs_owner_other_subject.rs",
        "rs_owner_condition_effect.rs",
        "rs_owner_fetch_arm_returns.rs",
        "rs_owner_denial_macro_capture.rs",
        "rs_owner_none_arm_continues.rs",
    ] {
        assert_has(fixture, rule);
    }
    assert_absent("rs_owner_identity_match.rs", rule);
    assert_absent("rs_owner_column_checked.rs", rule);
}

const CLIENT_AUTHZ: &str = "go.auth.client_controlled_authorization";

/// A role read from a request header decides who may run the `DELETE`.
#[test]
fn go_client_role_header_flags() {
    assert_lines("go_client_role_header_missing.go", CLIENT_AUTHZ, &[15]);
}

/// gin: a query flag named for a privilege, through a bool local.
#[test]
fn go_client_role_query_flag_flags() {
    assert_lines("go_client_role_query_flag_missing.go", CLIENT_AUTHZ, &[13]);
}

/// A cookie value grants the branch that answers; the 403 follows it.
#[test]
fn go_client_role_cookie_flags() {
    assert_lines("go_client_role_cookie_missing.go", CLIENT_AUTHZ, &[13]);
}

/// Middleware: the granted side hands the request to the wrapped handler.
#[test]
fn go_client_role_middleware_flags() {
    assert_lines("go_client_role_middleware_missing.go", CLIENT_AUTHZ, &[9]);
}

/// echo: a header accepted in place of the stored admin bit.
#[test]
fn go_client_role_or_bypass_flags() {
    assert_lines("go_client_role_or_bypass_missing.go", CLIENT_AUTHZ, &[15]);
}

/// The role claim of a token parsed without its signature is client data.
/// The parse itself is the JWT rule's finding, on its own line.
#[test]
fn go_client_role_unverified_claim_flags() {
    let file = "go_client_role_unverified_claim_missing.go";
    assert_lines(file, CLIENT_AUTHZ, &[22]);
    assert_lines(file, "go.auth.jwt_unverified_parse", &[15]);
}

/// A role from the caller's users row, from a verified token, or from the
/// request context that middleware fills is the server's.
#[test]
fn go_client_role_server_side_origins_are_clean() {
    for file in [
        "go_client_role_session_clean.go",
        "go_client_role_verified_claim_clean.go",
        "go_client_role_context_clean.go",
    ] {
        assert_absent(file, CLIENT_AUTHZ);
    }
}

/// A proxy identity header is the deployment's; a flag that names no
/// privilege is a feature switch.
#[test]
fn go_client_role_proxy_and_flag_are_clean() {
    for file in [
        "go_client_role_proxy_header_clean.go",
        "go_client_role_feature_flag_clean.go",
    ] {
        assert_absent(file, CLIENT_AUTHZ);
    }
}

/// A header value overwritten by a lookup is no longer the request's, a
/// role being granted to someone else is not the caller's claim, and a test
/// that lets an ordinary role through decides no privilege.
#[test]
fn go_client_role_overwritten_and_target_role_are_clean() {
    for file in [
        "go_client_role_overwritten_clean.go",
        "go_client_role_target_role_clean.go",
        "go_client_role_any_role_clean.go",
    ] {
        assert_absent(file, CLIENT_AUTHZ);
    }
}

/// Two headers in one test: the role header alone decides.  A check of the
/// role's form alone does not make it the server's.
#[test]
fn go_client_role_two_headers_flags() {
    assert_lines("go_client_role_two_headers_missing.go", CLIENT_AUTHZ, &[13]);
    assert_lines(
        "go_client_role_format_check_missing.go",
        CLIENT_AUTHZ,
        &[20],
    );
}

/// An environment variable is the deployment's, a role the server checks
/// the caller holds is no longer the client's word, and a header asked for
/// after a stored admin check only narrows access.
#[test]
fn go_client_role_settled_by_server_is_clean() {
    for file in [
        "go_client_role_env_clean.go",
        "go_client_role_checked_clean.go",
        "go_client_role_server_first_clean.go",
    ] {
        assert_absent(file, CLIENT_AUTHZ);
    }
}

/// A query copied to a local is still the request's; values the handler
/// builds itself are not.
#[test]
fn go_client_role_query_alias_flags() {
    assert_lines("go_client_role_query_alias_missing.go", CLIENT_AUTHZ, &[14]);
    assert_absent("go_client_role_built_values_clean.go", CLIENT_AUTHZ);
}

#[test]
fn go_client_role_requires_a_denial_response() {
    assert_lines(
        "go_client_role_public_status_values.go",
        CLIENT_AUTHZ,
        &[17],
    );
}

#[test]
fn rust_local_row_fetch_uses_only_the_sql_filter_argument() {
    assert_lines(
        "rs_local_row_fetch.rs",
        "rs.auth.missing_ownership_check",
        &[23, 68, 79],
    );
}

#[test]
fn rust_raw_actix_privilege_requires_a_client_value_and_denial() {
    assert_lines(
        "rs_raw_actix_role.rs",
        "rs.auth.client_controlled_authorization",
        &[4, 13, 62, 98, 106, 114],
    );
}
