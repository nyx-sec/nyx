use super::{
    dedup_value_refs, is_owner_field_subject, is_self_actor_subject, is_self_actor_type_text,
};
use crate::auth_analysis::model::{ValueRef, ValueSourceKind};

fn value_ref(name: &str, span: (usize, usize)) -> ValueRef {
    ValueRef {
        source_kind: ValueSourceKind::RequestParam,
        name: name.into(),
        base: None,
        field: None,
        index: None,
        span,
    }
}

#[test]
fn dedup_value_refs_keys_on_name_and_span_and_keeps_first_seen_order() {
    let mut refs = vec![
        value_ref("id", (0, 2)),
        value_ref("name", (0, 2)), // same span, other name: kept
        value_ref("id", (10, 12)), // same name, other span: kept
        value_ref("id", (0, 2)),   // exact repeat: dropped
        value_ref("name", (0, 2)), // exact repeat: dropped
        value_ref("token", (3, 8)),
        value_ref("id", (10, 12)), // exact repeat: dropped
    ];
    dedup_value_refs(&mut refs);
    let got: Vec<(&str, (usize, usize))> = refs.iter().map(|r| (r.name.as_str(), r.span)).collect();
    assert_eq!(
        got,
        vec![
            ("id", (0, 2)),
            ("name", (0, 2)),
            ("id", (10, 12)),
            ("token", (3, 8)),
        ]
    );
}

#[test]
fn dedup_value_refs_keeps_the_first_occurrence_of_a_duplicate() {
    let mut first = value_ref("id", (0, 2));
    first.base = Some("req".into());
    let mut later = value_ref("id", (0, 2));
    later.base = Some("other".into());
    let mut refs = vec![first, later];
    dedup_value_refs(&mut refs);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].base.as_deref(), Some("req"));
}

#[test]
fn is_self_actor_type_text_matches_known_wrappers() {
    // Tight exact set: bare names whose entire identity is "auth subject".
    assert!(is_self_actor_type_text("Authenticated"));
    assert!(is_self_actor_type_text("Identity"));
    assert!(is_self_actor_type_text("Principal"));

    // Structural form: <PREFIX>User<SUFFIX?>.
    assert!(is_self_actor_type_text("CurrentUser"));
    assert!(is_self_actor_type_text("SessionUser"));
    assert!(is_self_actor_type_text("AuthUser"));
    assert!(is_self_actor_type_text("AdminUser"));
    assert!(is_self_actor_type_text("AuthenticatedUser"));
    // Lemmy: LocalUserView (the real-repo motivation for the
    // structural recogniser).
    assert!(is_self_actor_type_text("LocalUserView"));
    assert!(is_self_actor_type_text("LocalUser"));
    assert!(is_self_actor_type_text("LoggedInUser"));
    assert!(is_self_actor_type_text("CurrentUserContext"));
    assert!(is_self_actor_type_text("AuthenticatedUserSession"));
    assert!(is_self_actor_type_text("SessionUserToken"));
    assert!(is_self_actor_type_text("AdminUserInfo"));
    // Qualified paths resolve to last segment.
    assert!(is_self_actor_type_text("crate::auth::CurrentUser"));
    assert!(is_self_actor_type_text("crate::user::LocalUserView"));
    assert!(is_self_actor_type_text("&CurrentUser"));
    assert!(is_self_actor_type_text("&mut AuthUser"));
    // Generic wrappers: match on the base segment.
    assert!(is_self_actor_type_text("CurrentUser<Admin>"));
    assert!(is_self_actor_type_text("LocalUserView<Admin>"));

    // Non-matches.
    // Bare `User`, too loose; commonly a deserialised payload type.
    assert!(!is_self_actor_type_text("User"));
    assert!(!is_self_actor_type_text("UserPreferences"));
    // `UserView` lacks an authority-prefix segment and stays a
    // payload-shaped name.
    assert!(!is_self_actor_type_text("UserView"));
    // No prefix vocabulary match, still rejected.
    assert!(!is_self_actor_type_text("PaymentUser"));
    // Wrong suffix vocabulary.
    assert!(!is_self_actor_type_text("CurrentUserPreferences"));
    // Framework extractors / unrelated types.
    assert!(!is_self_actor_type_text("Db"));
    assert!(!is_self_actor_type_text("Path<(i64,)>"));
    assert!(!is_self_actor_type_text("Json<Body>"));
    // `RequireAuth` / `RequireLogin` were dropped from the exact
    // set: they aren't `User`-bearing types and aren't
    // semantically the auth subject, they're guard markers.  The
    // route-aware `axum::classify_guard_type` still treats them
    // as a login guard via the looser substring match.
    assert!(!is_self_actor_type_text("RequireAuth"));
    assert!(!is_self_actor_type_text("RequireLogin"));
}

fn ident(name: &str) -> ValueRef {
    ValueRef {
        source_kind: ValueSourceKind::Identifier,
        name: name.to_string(),
        base: None,
        field: None,
        index: None,
        span: (0, 0),
    }
}

fn member(base: &str, field: &str) -> ValueRef {
    ValueRef {
        source_kind: ValueSourceKind::MemberField,
        name: format!("{base}.{field}"),
        base: Some(base.to_string()),
        field: Some(field.to_string()),
        index: None,
        span: (0, 0),
    }
}

fn session(base: &str, field: &str) -> ValueRef {
    ValueRef {
        source_kind: ValueSourceKind::Session,
        name: format!("{base}.{field}"),
        base: Some(base.to_string()),
        field: Some(field.to_string()),
        index: None,
        span: (0, 0),
    }
}

#[test]
fn is_owner_field_subject_matches_known_column_names() {
    assert!(is_owner_field_subject(&ident("owner_id")));
    assert!(is_owner_field_subject(&ident("user_id")));
    assert!(is_owner_field_subject(&ident("author_id")));
    assert!(is_owner_field_subject(&ident("created_by")));
    assert!(is_owner_field_subject(&member("row", "owner_id")));
    assert!(!is_owner_field_subject(&ident("group_id")));
    assert!(!is_owner_field_subject(&ident("doc_id")));
    assert!(!is_owner_field_subject(&ident("user")));
}

#[test]
fn is_self_actor_subject_matches_known_self_shapes() {
    assert!(is_self_actor_subject(&member("user", "id")));
    assert!(is_self_actor_subject(&member("current_user", "id")));
    assert!(is_self_actor_subject(&session("req.user", "id")));
    assert!(is_self_actor_subject(&session("ctx.session.user", "id")));
    // Wrong field.
    assert!(!is_self_actor_subject(&member("user", "workspace_id")));
    // Unknown base.
    assert!(!is_self_actor_subject(&member("target", "id")));
    // Plain identifier, no base.
    assert!(!is_self_actor_subject(&ident("user_id")));
}

#[test]
fn type_text_is_trpc_options_matches_alias_and_inline_marker() {
    use super::type_text_is_trpc_options;
    use std::collections::HashSet;
    let mut aliases = HashSet::new();
    aliases.insert("GetOptions".to_string());
    aliases.insert("UpdateOptions".to_string());

    // Inline `TrpcSessionUser` marker, accepted regardless of alias set.
    assert!(type_text_is_trpc_options(
        ": { ctx: { user: NonNullable<TrpcSessionUser> } }",
        &aliases
    ));
    assert!(type_text_is_trpc_options(
        ": { user: TrpcSessionUser }",
        &HashSet::new()
    ));

    // Plain alias name match.
    assert!(type_text_is_trpc_options(": GetOptions", &aliases));
    assert!(type_text_is_trpc_options("GetOptions", &aliases));

    // Generic-wrapped alias.
    assert!(type_text_is_trpc_options(": Promise<GetOptions>", &aliases));
    assert!(type_text_is_trpc_options(
        ": NonNullable<UpdateOptions>",
        &aliases
    ));

    // Negatives: alias not in set, no inline marker.
    assert!(!type_text_is_trpc_options(": OtherOptions", &aliases));
    assert!(!type_text_is_trpc_options(": Promise<Foo>", &aliases));
    assert!(!type_text_is_trpc_options(": SomeRandomType", &aliases));
    // Substring of a longer identifier must NOT match.
    assert!(!type_text_is_trpc_options(": MyGetOptionsX", &aliases));
}

#[test]
fn body_text_references_trpc_marker_recognises_known_markers() {
    use super::body_text_references_trpc_marker as bm;
    assert!(bm("type X = { user: NonNullable<TrpcSessionUser> }"));
    assert!(bm("interface Ctx extends TRPCContext { ... }"));
    assert!(bm("type Ctx = ProtectedTRPCContext"));
    assert!(bm("export type Y = { ctx: TrpcContext }"));
    // Negatives.
    assert!(!bm("type X = { user: User }"));
    assert!(!bm("type X = SessionContext"));
    assert!(!bm("type X = { foo: SomeContext }"));
}

/// Pin the string-level analogue used by
/// `value_is_self_scoped_session_id_chain`: it must accept the
/// same set of session-scoped bases that `checks.rs::
/// is_self_scoped_session_base` accepts.  When you add a new base
/// to one, add it to the other and update both tests.
#[test]
fn is_self_scoped_session_base_text_matches_known_session_bases() {
    use super::is_self_scoped_session_base_text as bt;
    // Express / passport idioms.
    assert!(bt("req.user"));
    assert!(bt("request.user"));
    assert!(bt("req.session.user"));
    assert!(bt("req.session.currentUser"));
    // Bare session.user (Next.js / NextAuth idiom).
    assert!(bt("session.user"));
    assert!(bt("session.currentUser"));
    // Koa ctx.state / ctx.session.
    assert!(bt("ctx.session.user"));
    assert!(bt("ctx.state.user"));
    // Negatives, bases that are NOT canonical authed-user roots.
    assert!(!bt("req.body"));
    assert!(!bt("req.params"));
    assert!(!bt("ctx.user"));
    assert!(!bt("data.user"));
    assert!(!bt("user"));
}

/// Pins the bare-`session` chain narrowing: ORM session verbs
/// (`commit` / `add` / `scalar` / `execute` / ...) are denylisted
///, they do not contribute auth Session evidence even though the
/// chain root is the literal name `session`.  Any other field-
/// shaped second segment (`user`, `user_id`, `workspace_id`,
/// `project_id`, `role`) keeps its Session classification so the
/// stale-authorization / missing-ownership rules still see
/// session-backed foreign ids.  Closes the airflow pytest cluster
/// where `session.commit()` made `unit_has_user_input_evidence`
/// return true on test methods with no actual user input, while
/// preserving the gin/rails/rocket stale-session fixtures whose
/// session chains use foreign-id field accessors.
#[test]
fn matches_session_context_denylists_orm_session_verbs() {
    use super::matches_session_context as msc;
    let v = |chain: &[&str]| chain.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    // Bare `session.<identity-field>`, auth context.
    assert!(msc(&v(&["session", "user"])));
    assert!(msc(&v(&["session", "user_id"])));
    assert!(msc(&v(&["session", "id"])));
    assert!(msc(&v(&["session", "uid"])));
    assert!(msc(&v(&["session", "email"])));
    assert!(msc(&v(&["session", "currentUser"])));
    // Foreign-id fields stored on the session, must remain auth
    // Session for the stale-authorization rule (gin/rails/rocket
    // fixtures).
    assert!(msc(&v(&["session", "workspace_id"])));
    assert!(msc(&v(&["session", "project_id"])));
    assert!(msc(&v(&["session", "role"])));
    assert!(msc(&v(&["session", "currentWorkspaceID"])));
    // SQLAlchemy verbs, NOT auth context.
    assert!(!msc(&v(&["session", "commit"])));
    assert!(!msc(&v(&["session", "rollback"])));
    assert!(!msc(&v(&["session", "scalar"])));
    assert!(!msc(&v(&["session", "scalars"])));
    assert!(!msc(&v(&["session", "add"])));
    assert!(!msc(&v(&["session", "delete"])));
    assert!(!msc(&v(&["session", "execute"])));
    assert!(!msc(&v(&["session", "flush"])));
    assert!(!msc(&v(&["session", "query"])));
    assert!(!msc(&v(&["session", "merge"])));
    assert!(!msc(&v(&["session", "refresh"])));
    assert!(!msc(&v(&["session", "close"])));
    // Bare `session` alone (length 1) stays auth, covers
    // subscript shapes like `session[:workspace_id]` whose object
    // is just the bare `session` identifier.
    assert!(msc(&v(&["session"])));
    // `req.session.user`, unchanged: explicit auth-session base.
    assert!(msc(&v(&["req", "session", "user"])));
    // `request.session`, unchanged: req/request-prefixed arm
    // recognises `session` regardless of any subsequent segment.
    assert!(msc(&v(&["request", "session"])));
    // `current_user.<x>`, unambiguous chain root, fires regardless.
    assert!(msc(&v(&["current_user", "id"])));
    assert!(msc(&v(&["current_user", "preferences"])));
}

/// Rust `parameter` nodes carry both a `pattern` field (the
/// binding) and a `type` field (the annotation).  Until the
/// `parameter` arm in `collect_param_names`, the recursive default
/// arm collected identifiers from the `type` subtree as well ,
/// turning `dst: &std::path::Path` into the param name set
/// `["dst", "std", "path", "Path"]`.  `path` then matched the
/// framework-request-name allow-list in `is_external_input_param_name`,
/// gating `unit_has_user_input_evidence` open on internal helpers
/// that take a filesystem-path argument and re-firing
/// `missing_ownership_check` at every id-shaped operation
/// downstream.  The arm restricts descent to the `pattern` field
/// for Rust parameters so only true binding names reach
/// `unit.params`.  Real-repo motivation:
/// meilisearch/index-scheduler/src/scheduler/process_snapshot_creation.rs::remove_tasks
/// (`dst: &std::path::Path` made every `db.delete(task.uid)` call
/// fire missing-ownership-check).  Same shape would also fire for
/// Rust functions taking `req: &Request<...>`,
/// `ctx: &Context<T>`, etc., where the type tail matches the
/// framework name list but the binding is unrelated.
#[test]
fn collect_param_names_rust_skips_type_segment_idents() {
    use super::function_params;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let src = b"unsafe fn remove_tasks(tasks: &[Task], dst: &std::path::Path, sz: usize) {}";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = tree
        .root_node()
        .child(0)
        .expect("source_file should have a function");
    let params = function_params(func, src);
    assert_eq!(
        params,
        vec!["tasks".to_string(), "dst".to_string(), "sz".to_string()],
        "type-segment idents (`std`, `path`, `Path`) must NOT pollute the param-name set"
    );
}

#[test]
fn collect_param_names_rust_handles_request_typed_params() {
    // `req: &Request<Body>`, `Request` and `Body` lowercase to
    // `request` and `body`, both in the framework name list.  The
    // binding `req` is the only legitimate param name.
    use super::function_params;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let src = b"fn handle(req: &Request<Body>, state: AppState) -> Response { todo!() }";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = tree.root_node().child(0).expect("function");
    let params = function_params(func, src);
    assert_eq!(
        params,
        vec!["req".to_string(), "state".to_string()],
        "type idents `Request`/`Body`/`Response`/`AppState` must not leak as params"
    );
}

#[test]
fn collect_param_names_rust_destructured_pattern_picks_up_bindings() {
    // Tuple-pattern binding: `((a, b)): (u32, u32)` should yield
    // both bound names from the pattern subtree, but NOT the type
    // segment `u32`.
    use super::function_params;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let src = b"fn split((a, b): (u32, u32)) {}";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = tree.root_node().child(0).expect("function");
    let params = function_params(func, src);
    assert!(params.contains(&"a".to_string()), "got {:?}", params);
    assert!(params.contains(&"b".to_string()), "got {:?}", params);
    assert!(!params.contains(&"u32".to_string()), "got {:?}", params);
}

/// Go's stdlib `context.Context` is the canonical first-param of
/// most functions but is NOT user input ─ it carries deadline /
/// cancellation / value-bag, never an HTTP request.  The Go arm of
/// `collect_param_names` drops the param entirely when its type is
/// `context.Context` so the bare name `ctx` doesn't trip the
/// framework-request-name allow-list.
///
/// Real-repo motivation:
/// `/Users/elipeter/oss/gitea/services/packages/packages.go::AddFileToExistingPackage`
/// and ~1900 sibling helpers passed
/// `unit_has_user_input_evidence` solely on this param.
#[test]
fn collect_param_names_go_drops_context_context_param() {
    use super::function_params;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let src = b"package x\nfunc GetPackage(ctx context.Context, info *PackageInfo) {}\n";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = (0..tree.root_node().named_child_count())
        .filter_map(|i| tree.root_node().named_child(i as u32))
        .find(|n| n.kind() == "function_declaration")
        .expect("file should have a function_declaration");
    let params = function_params(func, src);
    assert!(
        !params.contains(&"ctx".to_string()),
        "ctx context.Context must be dropped: got {:?}",
        params
    );
    assert!(
        !params.contains(&"context".to_string()) && !params.contains(&"Context".to_string()),
        "type-segment idents must not leak: got {:?}",
        params
    );
    assert!(
        params.contains(&"info".to_string()),
        "non-context typed params keep their name: got {:?}",
        params
    );
    assert!(
        !params.contains(&"PackageInfo".to_string()),
        "type-segment idents must not leak from non-context params either: got {:?}",
        params
    );
}

/// Per-framework `*context.APIContext` (gitea), `*gin.Context`,
/// `iris.Context`, `*fiber.Ctx` and similar ARE user input ─ the
/// type-aware filter must NOT drop these.  The non-stdlib package
/// name distinguishes them from the stdlib `context.Context`.
#[test]
fn collect_param_names_go_keeps_framework_context_param() {
    use super::function_params;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let src = b"package x\nfunc Handle(ctx *context.APIContext) {}\n";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = (0..tree.root_node().named_child_count())
        .filter_map(|i| tree.root_node().named_child(i as u32))
        .find(|n| n.kind() == "function_declaration")
        .expect("file should have a function_declaration");
    let params = function_params(func, src);
    assert!(
        params.contains(&"ctx".to_string()),
        "framework-bearing ctx must survive: got {:?}",
        params
    );
}

/// Multiple-name single-type Go declarations (`a, b int`) must
/// surface every name.
#[test]
fn collect_param_names_go_multi_name_param_decl() {
    use super::function_params;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let src = b"package x\nfunc Add(a, b int, ctx context.Context) {}\n";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = (0..tree.root_node().named_child_count())
        .filter_map(|i| tree.root_node().named_child(i as u32))
        .find(|n| n.kind() == "function_declaration")
        .expect("file should have a function_declaration");
    let params = function_params(func, src);
    assert!(params.contains(&"a".to_string()), "got {:?}", params);
    assert!(params.contains(&"b".to_string()), "got {:?}", params);
    assert!(!params.contains(&"ctx".to_string()), "got {:?}", params);
    assert!(!params.contains(&"int".to_string()), "got {:?}", params);
}

/// DAO-helper shape (`func GetRunByRepoAndID(ctx context.Context,
/// repoID, runID int64)`): id-like names with bounded primitive
/// scalar types are caller-passed scope identifiers, NOT user
/// input.  For non-route units (`function_params`,
/// `include_id_like_typed = false`), they must NOT lift into
/// `unit.params` — that would gate `unit_has_user_input_evidence`
/// open on every internal Go ORM helper and over-fire
/// `go.auth.missing_ownership_check`.
///
/// Real-repo trigger:
/// `/Users/elipeter/oss/gitea/models/actions/run_job.go::
/// GetRunByRepoAndID` and ~957 sibling helpers across gitea's
/// `models/...` DAO layer.  Same shape over-fires on minio's
/// `cmd/iam-*-store` and is the canonical Go ORM helper signature.
#[test]
fn collect_param_names_go_drops_id_like_scalar_params_for_dao_helper() {
    use super::function_params;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let src = b"package x\nfunc GetRunByRepoAndID(ctx context.Context, repoID, runID int64) {}\n";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = (0..tree.root_node().named_child_count())
        .filter_map(|i| tree.root_node().named_child(i as u32))
        .find(|n| n.kind() == "function_declaration")
        .expect("file should have a function_declaration");
    let params = function_params(func, src);
    assert!(
        !params.contains(&"ctx".to_string()),
        "context.Context dropped: got {:?}",
        params
    );
    assert!(
        !params.contains(&"repoID".to_string()),
        "id-like scalar param dropped for DAO helper: got {:?}",
        params
    );
    assert!(
        !params.contains(&"runID".to_string()),
        "id-like scalar param dropped for DAO helper: got {:?}",
        params
    );
    assert!(
        params.is_empty(),
        "no params survive on DAO-shape helper: got {:?}",
        params
    );
}

/// Conservative scope: only **bounded primitive scalar** types
/// trigger the id-like drop.  Pointer / struct / slice types are
/// payload shapes that may or may not be user-controlled — leave
/// them alone so non-DAO helpers retain their evidence.
#[test]
fn collect_param_names_go_keeps_id_like_pointer_struct_param() {
    use super::function_params;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    // `runnerID *Runner` — id-like name, but the type is a pointer
    // (payload shape), so the param name must survive.
    let src = b"package x\nfunc UpdateRunner(ctx context.Context, runnerID *Runner) {}\n";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = (0..tree.root_node().named_child_count())
        .filter_map(|i| tree.root_node().named_child(i as u32))
        .find(|n| n.kind() == "function_declaration")
        .expect("file should have a function_declaration");
    let params = function_params(func, src);
    assert!(
        params.contains(&"runnerID".to_string()),
        "id-like pointer param survives: got {:?}",
        params
    );
}

/// Route handlers go through `function_params_route_handler`
/// (`include_id_like_typed = true`) — the id-like-scalar filter
/// must NOT trip there.  Path-param-on-REST-route is *the*
/// primary user input and middleware-injected auth checks rely on
/// these names being present in `unit.params`.
#[test]
fn collect_param_names_go_route_handler_keeps_id_like_scalar_params() {
    use super::function_params_route_handler;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let src = b"package x\nfunc GetRepo(ctx context.Context, repoID int64) {}\n";
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let func = (0..tree.root_node().named_child_count())
        .filter_map(|i| tree.root_node().named_child(i as u32))
        .find(|n| n.kind() == "function_declaration")
        .expect("file should have a function_declaration");
    let params = function_params_route_handler(func, src);
    assert!(
        params.contains(&"repoID".to_string()),
        "id-like scalar param kept for route handler: got {:?}",
        params
    );
}

/// Pin `member_chain` output for the SQLAlchemy queryset chain
/// `select(C).filter_by(id=x)`.  Pre-fix, Python `call` nodes use a
/// `function` field (not `receiver`/`method`) so the recursive call
/// arm returned an empty Vec, reducing the chain to bare
/// `["filter_by"]`.  The fix: (1) traverse `function` field in the
/// `call` arm; (2) the parent attribute branch appends `()` to last
/// segment when its `object` is a call.  Together they produce
/// `["select()", "filter_by"]` so `receiver_is_chained_call` detects
/// the intermediate-call shape.
#[test]
fn member_chain_python_select_filter_by_chain_marks_intermediate_call() {
    use super::{callee_name, member_chain};
    use tree_sitter::{Node, Parser};

    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
        .unwrap();
    let src = b"x = select(C).filter_by(id=u)\n";
    let tree = parser.parse(src.as_slice(), None).unwrap();

    fn find_outer_call<'a>(node: Node<'a>) -> Option<Node<'a>> {
        if node.kind() == "call"
            && let Some(function) = node.child_by_field_name("function")
            && function.kind() == "attribute"
        {
            return Some(node);
        }
        for i in 0..node.named_child_count() {
            if let Some(child) = node.named_child(i as u32)
                && let Some(found) = find_outer_call(child)
            {
                return Some(found);
            }
        }
        None
    }

    let outer_call = find_outer_call(tree.root_node())
        .expect("expected outer call node `select(C).filter_by(id=u)`");

    assert_eq!(
        member_chain(outer_call, src),
        vec!["select()".to_string(), "filter_by".to_string()],
        "Python chained call must produce `[select(), filter_by]` so receiver_is_chained_call detects the intermediate-call shape",
    );
    assert_eq!(
        callee_name(outer_call, src),
        "select().filter_by".to_string(),
        "callee_name joins the chain with `.`",
    );
}

/// Regression guard: simple Python `obj.method(arg)` callees keep
/// their previous `member_chain` output (`["obj", "method"]`).  The
/// `function`-field traversal must not pollute non-chained shapes.
#[test]
fn member_chain_python_simple_attribute_call_unchanged() {
    use super::callee_name;
    use tree_sitter::{Node, Parser};

    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
        .unwrap();
    let src = b"x = obj.method(a)\n";
    let tree = parser.parse(src.as_slice(), None).unwrap();

    fn find_call<'a>(node: Node<'a>) -> Option<Node<'a>> {
        if node.kind() == "call" {
            return Some(node);
        }
        for i in 0..node.named_child_count() {
            if let Some(child) = node.named_child(i as u32)
                && let Some(found) = find_call(child)
            {
                return Some(found);
            }
        }
        None
    }

    let call_node = find_call(tree.root_node()).expect("expected `obj.method(a)` call");
    assert_eq!(
        callee_name(call_node, src),
        "obj.method".to_string(),
        "simple attribute call must not pick up `()` markers",
    );
}

mod ruby_visibility_and_callbacks {
    use super::super::{
        RubyVisibility, ruby_callback_target_names, ruby_method_is_callback_or_private,
        ruby_method_visibility,
    };
    use tree_sitter::{Node, Parser, Tree};

    fn parse(src: &str) -> (Tree, Vec<u8>) {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE))
            .unwrap();
        let bytes = src.as_bytes().to_vec();
        let tree = parser.parse(bytes.as_slice(), None).expect("parse");
        (tree, bytes)
    }

    fn find_class_body<'a>(node: Node<'a>) -> Option<Node<'a>> {
        if node.kind() == "class" {
            return node.child_by_field_name("body");
        }
        for idx in 0..node.named_child_count() {
            let Some(child) = node.named_child(idx as u32) else {
                continue;
            };
            if let Some(body) = find_class_body(child) {
                return Some(body);
            }
        }
        None
    }

    #[test]
    fn bare_private_directive_marks_subsequent_methods_private() {
        let src = "class C\n  def public_a; end\n  private\n  def helper_b; end\n  def helper_c; end\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let vis = ruby_method_visibility(body, &bytes);
        assert_eq!(vis.get("public_a").copied(), Some(RubyVisibility::Public));
        assert_eq!(vis.get("helper_b").copied(), Some(RubyVisibility::Private));
        assert_eq!(vis.get("helper_c").copied(), Some(RubyVisibility::Private));
    }

    #[test]
    fn targeted_private_marks_only_named_methods() {
        let src = "class C\n  def a; end\n  def b; end\n  def c; end\n  private :a, :c\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let vis = ruby_method_visibility(body, &bytes);
        assert_eq!(vis.get("a").copied(), Some(RubyVisibility::Private));
        assert_eq!(vis.get("b").copied(), Some(RubyVisibility::Public));
        assert_eq!(vis.get("c").copied(), Some(RubyVisibility::Private));
    }

    #[test]
    fn public_directive_re_opens_visibility() {
        let src = "class C\n  private\n  def a; end\n  public\n  def b; end\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let vis = ruby_method_visibility(body, &bytes);
        assert_eq!(vis.get("a").copied(), Some(RubyVisibility::Private));
        assert_eq!(vis.get("b").copied(), Some(RubyVisibility::Public));
    }

    #[test]
    fn protected_directive_recognised() {
        let src = "class C\n  protected\n  def helper; end\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let vis = ruby_method_visibility(body, &bytes);
        assert_eq!(vis.get("helper").copied(), Some(RubyVisibility::Protected));
    }

    #[test]
    fn before_action_collects_callback_target_names() {
        let src = "class C\n  before_action :set_account\n  before_action :set_user, only: [:show, :update]\n  def show; end\n  def set_account; end\n  def set_user; end\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let callbacks = ruby_callback_target_names(body, &bytes);
        assert!(callbacks.contains("set_account"));
        assert!(callbacks.contains("set_user"));
        // `only:` / `except:` keys must not pollute the target set.
        assert!(!callbacks.contains("show"));
        assert!(!callbacks.contains("update"));
        assert!(!callbacks.contains("only"));
    }

    #[test]
    fn before_action_block_form_yields_no_targets() {
        // Block form `before_action do ... end` carries no symbol arg.
        let src = "class C\n  before_action do\n    require_login\n  end\n  def show; end\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let callbacks = ruby_callback_target_names(body, &bytes);
        assert!(callbacks.is_empty(), "got {:?}", callbacks);
    }

    #[test]
    fn skip_before_action_target_collected() {
        let src = "class C\n  skip_before_action :authenticate_user!, only: [:index]\n  def index; end\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let callbacks = ruby_callback_target_names(body, &bytes);
        assert!(callbacks.contains("authenticate_user!"));
    }

    #[test]
    fn legacy_before_filter_alias_collected() {
        let src = "class C\n  before_filter :legacy_helper\n  def legacy_helper; end\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let callbacks = ruby_callback_target_names(body, &bytes);
        assert!(callbacks.contains("legacy_helper"));
    }

    #[test]
    fn callback_target_or_private_predicate_combines_layers() {
        // Private method → suppressed.
        // Public callback target → suppressed.
        // Public non-callback method → kept.
        let src = "class C\n  before_action :set_account\n  def show; end\n  def set_account; end\n  private\n  def helper; end\nend\n";
        let (tree, bytes) = parse(src);
        let body = find_class_body(tree.root_node()).expect("body");
        let visibility = ruby_method_visibility(body, &bytes);
        let callbacks = ruby_callback_target_names(body, &bytes);
        assert!(!ruby_method_is_callback_or_private(
            "show",
            &visibility,
            &callbacks
        ));
        assert!(ruby_method_is_callback_or_private(
            "set_account",
            &visibility,
            &callbacks
        ));
        assert!(ruby_method_is_callback_or_private(
            "helper",
            &visibility,
            &callbacks
        ));
    }
}

#[test]
fn trpc_options_destructure_param_seeds_self_scoped_session_base() {
    // Cal.com-shaped TRPC handler: parameter is a destructured
    // options alias whose `ctx` field's nested type literal
    // references `TrpcSessionUser`. `FileMeta::scan` adds
    // `GetOptions` to `trpc_alias_names` (body-text marker hit);
    // `collect_trpc_ctx_param` then fires on the
    // `required_parameter` and seeds `ctx.user` into the unit's
    // `self_scoped_session_bases`.
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        ))
        .unwrap();
    let src = br#"
type TrpcSessionUser = { id: number };
type GetOptions = {
  ctx: { user: NonNullable<TrpcSessionUser> };
  input: { id: number };
};
export const handleGet = async ({ ctx, input }: GetOptions) => {
  return prisma.booking.findFirst({ where: { id: input.id, userId: ctx.user.id } });
};
"#;
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let meta = super::FileMeta::scan(tree.root_node(), src);
    assert!(
        meta.trpc_alias_names.contains("GetOptions"),
        "trpc_alias_names missing GetOptions: {:?}",
        meta.trpc_alias_names
    );

    let rules = crate::auth_analysis::config::AuthAnalysisRules::disabled();
    let mut model = crate::auth_analysis::model::AuthorizationModel::default();
    super::collect_top_level_units(tree.root_node(), src, &rules, &mut model);
    let unit = model
        .units
        .iter()
        .find(|u| u.name.as_deref() == Some("handleGet"))
        .expect("handleGet unit");
    assert!(
        unit.self_scoped_session_bases.contains("ctx.user"),
        "self_scoped_session_bases missing ctx.user: {:?}",
        unit.self_scoped_session_bases
    );
}

/// Pin the JS/TS post-fetch ownership-equality recogniser added in
/// session 0011.  The `if_statement` arm of `collect_unit_state`
/// must dispatch to `detect_ownership_equality_check` (previously
/// only `if_expression` did), the strict `!==` operator must be
/// recognised as inequality, the framework denial helper
/// `notFound()` must count as an early-exit witness, and the JS/TS
/// `variable_declarator` arm must populate `row_population_data`
/// so the synthetic `Ownership` AuthCheck attributes back to the
/// row's let line.
#[test]
fn detect_post_fetch_ownership_jsts_with_strict_neq_and_denial_call() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        ))
        .unwrap();
    let src = br#"
declare class Repo { findById(id: string): Promise<{ userId: number }>; }
declare function getServerSession(): Promise<{ user?: { id: number } } | null>;
declare function notFound(): never;
export async function handleGet({ id }: { id: string }) {
  const session = await getServerSession();
  if (!session?.user?.id) return null;
  const repo: Repo = new Repo();
  const webhook = await repo.findById(id);
  if (webhook.userId !== session.user.id) {
    notFound();
  }
  return webhook;
}
"#;
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let rules = crate::auth_analysis::config::AuthAnalysisRules::disabled();
    let mut model = crate::auth_analysis::model::AuthorizationModel::default();
    super::collect_top_level_units(tree.root_node(), src, &rules, &mut model);
    let unit = model
        .units
        .iter()
        .find(|u| u.name.as_deref() == Some("handleGet"))
        .expect("handleGet unit");

    let webhook_pop = unit
        .row_population_data
        .get("webhook")
        .expect("collect_row_population must populate `webhook` from variable_declarator");
    // The `let webhook = await repo.findById(id)` line should
    // anchor at the call site, not the let line.  In this fixture
    // both are on the same line so the back-dating is invisible
    // here, the assertion is that the entry exists.
    assert!(webhook_pop[0].0 > 0);

    let owner_check = unit
        .auth_checks
        .iter()
        .find(|c| matches!(c.kind, super::AuthCheckKind::Ownership))
        .expect("ownership-equality detector must emit an Ownership AuthCheck");
    let owner_subject = owner_check
        .subjects
        .iter()
        .find(|s| s.field.as_deref() == Some("userId"))
        .expect("Ownership AuthCheck must carry the owner field subject");
    assert_eq!(
        owner_subject.base.as_deref(),
        Some("webhook"),
        "owner subject base must be the row var: {:?}",
        owner_subject
    );
}

/// Pin the NextAuth Adapter factory recogniser added in session
/// 0030.  `body_returns_nextauth_options` must flip on for the
/// cal.com `function CalComAdapter(client): Adapter { return {
/// createUser, getUser, getUserByAccount, ... } }` shape so that
/// `is_nextauth_callback_unit` suppresses the missing-ownership
/// rule across the inner Adapter methods (their operations
/// accumulate onto the outer factory's unit).
#[test]
fn nextauth_adapter_factory_flags_outer_unit() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        ))
        .unwrap();
    let src = br#"
declare const prismaClient: any;
export default function CalComAdapter(client: any) {
  return {
    createUser: async (data: { email: string }) => {
      const user = await prismaClient.user.create({ data });
      return user;
    },
    getUser: async (id: string) => {
      const user = await prismaClient.user.findUnique({ where: { id } });
      return user;
    },
    async getUserByAccount(providerAccountId: { provider: string; providerAccountId: string }) {
      const account = await prismaClient.account.findUnique({
        where: { provider_providerAccountId: providerAccountId },
        select: { user: true },
      });
      return account?.user ?? null;
    },
    createVerificationToken: async (data: any) => prismaClient.verificationToken.create({ data }),
    useVerificationToken: async (identifier: any) => prismaClient.verificationToken.delete({ where: identifier }),
    linkAccount: async (account: any) => prismaClient.account.create({ data: account }),
    unlinkAccount: async (providerAccountId: any) => prismaClient.account.delete({ where: providerAccountId }),
  };
}
"#;
    let tree = parser.parse(src.as_slice(), None).unwrap();
    // Production-faithful TS rules (finding_prefix `js.auth`): the NextAuth
    // options-factory scan is gated to `is_object_literal_lang()`, which a TS
    // file always satisfies in the real pipeline.  (`disabled()` rules would
    // suppress the scan.)
    let rules = crate::auth_analysis::config::build_auth_rules(
        &crate::utils::config::Config::default(),
        "typescript",
    );
    let mut model = crate::auth_analysis::model::AuthorizationModel::default();
    super::collect_top_level_units(tree.root_node(), src, &rules, &mut model);
    let unit = model
        .units
        .iter()
        .find(|u| u.name.as_deref() == Some("CalComAdapter"))
        .expect("CalComAdapter unit");
    assert!(
        unit.is_nextauth_options_factory,
        "Adapter factory must set is_nextauth_options_factory: \
             {:?}",
        unit.name
    );
}

/// Negative: a generic CRUD repo with `createUser` / `getUser` /
/// `updateUser` / `deleteUser` (no Adapter-distinctive method
/// names) must NOT be flagged as a NextAuth Adapter.  Without the
/// distinctive-name gate any plain user repo would suppress
/// missing-ownership findings.
#[test]
fn nextauth_adapter_recogniser_rejects_generic_crud_repo() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        ))
        .unwrap();
    let src = br#"
declare const db: any;
export function makeUserRepo() {
  return {
    createUser: async (data: any) => db.user.create({ data }),
    getUser: async (id: string) => db.user.findUnique({ where: { id } }),
    updateUser: async (id: string, data: any) => db.user.update({ where: { id }, data }),
    deleteUser: async (id: string) => db.user.delete({ where: { id } }),
  };
}
"#;
    let tree = parser.parse(src.as_slice(), None).unwrap();
    // Production-faithful TS rules (see the positive test): the recogniser
    // must genuinely REJECT this generic CRUD repo, not merely be skipped by
    // the language gate.
    let rules = crate::auth_analysis::config::build_auth_rules(
        &crate::utils::config::Config::default(),
        "typescript",
    );
    let mut model = crate::auth_analysis::model::AuthorizationModel::default();
    super::collect_top_level_units(tree.root_node(), src, &rules, &mut model);
    let unit = model
        .units
        .iter()
        .find(|u| u.name.as_deref() == Some("makeUserRepo"))
        .expect("makeUserRepo unit");
    assert!(
        !unit.is_nextauth_options_factory,
        "generic CRUD repo must NOT be flagged as Adapter: {:?}",
        unit.name
    );
}

/// Only a custom decorator that names the caller injects the parameter.
/// GraphQL `@Args`, microservice `@Payload` and decorators that say
/// nothing about the caller leave it request-supplied.
#[test]
fn ts_injected_params_need_a_decorator_that_names_the_caller() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        ))
        .unwrap();
    let src = br#"
class DocsResolver {
  docs(
    @Args('ownerId') ownerId: string,
    @Payload('authorId') authorId: string,
    @Tagged() tagged: string,
    @CurrentUserId() currentUserId: string,
    @AuthUser() me: string,
    @Param('id') id: string,
  ) {}
}
"#;
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let mut stack = vec![tree.root_node()];
    let mut method = None;
    while let Some(node) = stack.pop() {
        if node.kind() == "method_definition" {
            method = Some(node);
            break;
        }
        for i in 0..node.named_child_count() {
            stack.extend(node.named_child(i as u32));
        }
    }
    let injected = super::framework_injected_params(method.expect("method"), src);
    let mut got: Vec<&str> = injected.iter().map(String::as_str).collect();
    got.sort_unstable();
    assert_eq!(got, vec!["currentUserId", "me"]);
}
