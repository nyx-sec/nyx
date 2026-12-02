//! Concrete [`super::FrameworkAdapter`] implementations.
//!
//! Phase 03 (Track J.1) landed the first four adapters — one per
//! language carrying the `Cap::DESERIALIZE` corpus.  Phase 04 (Track
//! J.2) adds five more, one per template engine carrying the
//! `Cap::SSTI` corpus: Jinja2 (Python), ERB (Ruby), Twig (PHP),
//! Thymeleaf (Java), Handlebars (JavaScript).  Each adapter detects
//! the language's canonical sink inside a function body and stamps a
//! [`super::FrameworkBinding`] with
//! [`crate::evidence::EntryKind::Function`].  Track L.1+ will register
//! the route / framework adapters; the per-cap sink adapters live
//! here so the per-language verticals can ship independently.
//! Adapter files are grouped by language or adapter family while their modules stay at this level.

#[path = "cryptography/crypto_go.rs"]
pub mod crypto_go;
#[path = "cryptography/crypto_java.rs"]
pub mod crypto_java;
#[path = "cryptography/crypto_js.rs"]
pub mod crypto_js;
#[path = "cryptography/crypto_php.rs"]
pub mod crypto_php;
#[path = "cryptography/crypto_python.rs"]
pub mod crypto_python;
#[path = "cryptography/crypto_ruby.rs"]
pub mod crypto_ruby;
#[path = "cryptography/crypto_rust.rs"]
pub mod crypto_rust;
#[path = "data_exfiltration/data_exfil_go.rs"]
pub mod data_exfil_go;
#[path = "data_exfiltration/data_exfil_java.rs"]
pub mod data_exfil_java;
#[path = "data_exfiltration/data_exfil_js.rs"]
pub mod data_exfil_js;
#[path = "data_exfiltration/data_exfil_php.rs"]
pub mod data_exfil_php;
#[path = "data_exfiltration/data_exfil_python.rs"]
pub mod data_exfil_python;
#[path = "data_exfiltration/data_exfil_ruby.rs"]
pub mod data_exfil_ruby;
#[path = "data_exfiltration/data_exfil_rust.rs"]
pub mod data_exfil_rust;
#[path = "languages/go/go_chi.rs"]
pub mod go_chi;
#[path = "languages/go/go_echo.rs"]
pub mod go_echo;
#[path = "languages/go/go_fiber.rs"]
pub mod go_fiber;
#[path = "languages/go/go_gin.rs"]
pub mod go_gin;
#[path = "languages/go/go_routes.rs"]
pub mod go_routes;
#[path = "graphql/graphql_apollo.rs"]
pub mod graphql_apollo;
#[path = "graphql/graphql_gqlgen.rs"]
pub mod graphql_gqlgen;
#[path = "graphql/graphql_graphene.rs"]
pub mod graphql_graphene;
#[path = "graphql/graphql_juniper.rs"]
pub mod graphql_juniper;
#[path = "graphql/graphql_relay.rs"]
pub mod graphql_relay;
#[path = "headers/header_go.rs"]
pub mod header_go;
#[path = "headers/header_java.rs"]
pub mod header_java;
#[path = "headers/header_js.rs"]
pub mod header_js;
#[path = "headers/header_php.rs"]
pub mod header_php;
#[path = "headers/header_python.rs"]
pub mod header_python;
#[path = "headers/header_ruby.rs"]
pub mod header_ruby;
#[path = "headers/header_rust.rs"]
pub mod header_rust;
#[path = "languages/java/java_deserialize.rs"]
pub mod java_deserialize;
#[path = "languages/java/java_micronaut.rs"]
pub mod java_micronaut;
#[path = "languages/java/java_quarkus.rs"]
pub mod java_quarkus;
#[path = "languages/java/java_routes.rs"]
pub mod java_routes;
#[path = "languages/java/java_servlet.rs"]
pub mod java_servlet;
#[path = "languages/java/java_spring.rs"]
pub mod java_spring;
#[path = "languages/java/java_thymeleaf.rs"]
pub mod java_thymeleaf;
#[path = "languages/javascript/js_express.rs"]
pub mod js_express;
#[path = "languages/javascript/js_fastify.rs"]
pub mod js_fastify;
#[path = "languages/javascript/js_handlebars.rs"]
pub mod js_handlebars;
#[path = "languages/javascript/js_koa.rs"]
pub mod js_koa;
#[path = "languages/javascript/js_nest.rs"]
pub mod js_nest;
#[path = "languages/javascript/js_routes.rs"]
pub mod js_routes;
#[path = "message_brokers/kafka_java.rs"]
pub mod kafka_java;
#[path = "message_brokers/kafka_python.rs"]
pub mod kafka_python;
#[path = "ldap/ldap_php.rs"]
pub mod ldap_php;
#[path = "ldap/ldap_python.rs"]
pub mod ldap_python;
#[path = "ldap/ldap_spring.rs"]
pub mod ldap_spring;
#[path = "middleware/middleware_django.rs"]
pub mod middleware_django;
#[path = "middleware/middleware_express.rs"]
pub mod middleware_express;
#[path = "middleware/middleware_laravel.rs"]
pub mod middleware_laravel;
#[path = "middleware/middleware_rails.rs"]
pub mod middleware_rails;
#[path = "middleware/middleware_spring.rs"]
pub mod middleware_spring;
#[path = "migrations/migration_django.rs"]
pub mod migration_django;
#[path = "migrations/migration_flask.rs"]
pub mod migration_flask;
#[path = "migrations/migration_flyway.rs"]
pub mod migration_flyway;
#[path = "migrations/migration_go_migrate.rs"]
pub mod migration_go_migrate;
#[path = "migrations/migration_knex.rs"]
pub mod migration_knex;
#[path = "migrations/migration_laravel.rs"]
pub mod migration_laravel;
#[path = "migrations/migration_liquibase.rs"]
pub mod migration_liquibase;
#[path = "migrations/migration_prisma.rs"]
pub mod migration_prisma;
#[path = "migrations/migration_rails.rs"]
pub mod migration_rails;
#[path = "migrations/migration_refinery.rs"]
pub mod migration_refinery;
#[path = "migrations/migration_sequelize.rs"]
pub mod migration_sequelize;
#[path = "migrations/migration_sqlx.rs"]
pub mod migration_sqlx;
#[path = "message_brokers/nats_go.rs"]
pub mod nats_go;
#[path = "languages/php/php_codeigniter.rs"]
pub mod php_codeigniter;
#[path = "languages/php/php_laravel.rs"]
pub mod php_laravel;
#[path = "languages/php/php_routes.rs"]
pub mod php_routes;
#[path = "languages/php/php_symfony.rs"]
pub mod php_symfony;
#[path = "languages/php/php_twig.rs"]
pub mod php_twig;
#[path = "languages/php/php_unserialize.rs"]
pub mod php_unserialize;
#[path = "prototype_pollution/pp_json_deep_assign.rs"]
pub mod pp_json_deep_assign;
#[path = "prototype_pollution/pp_lodash_merge.rs"]
pub mod pp_lodash_merge;
#[path = "prototype_pollution/pp_object_assign.rs"]
pub mod pp_object_assign;
#[path = "message_brokers/pubsub_go.rs"]
pub mod pubsub_go;
#[path = "message_brokers/pubsub_python.rs"]
pub mod pubsub_python;
#[path = "languages/python/python_django.rs"]
pub mod python_django;
#[path = "languages/python/python_fastapi.rs"]
pub mod python_fastapi;
#[path = "languages/python/python_flask.rs"]
pub mod python_flask;
#[path = "languages/python/python_jinja2.rs"]
pub mod python_jinja2;
#[path = "languages/python/python_pickle.rs"]
pub mod python_pickle;
#[path = "languages/python/python_routes.rs"]
pub mod python_routes;
#[path = "languages/python/python_starlette.rs"]
pub mod python_starlette;
#[path = "message_brokers/rabbit_java.rs"]
pub mod rabbit_java;
#[path = "message_brokers/rabbit_python.rs"]
pub mod rabbit_python;
#[path = "redirects/redirect_go.rs"]
pub mod redirect_go;
#[path = "redirects/redirect_java.rs"]
pub mod redirect_java;
#[path = "redirects/redirect_js.rs"]
pub mod redirect_js;
#[path = "redirects/redirect_php.rs"]
pub mod redirect_php;
#[path = "redirects/redirect_python.rs"]
pub mod redirect_python;
#[path = "redirects/redirect_ruby.rs"]
pub mod redirect_ruby;
#[path = "redirects/redirect_rust.rs"]
pub mod redirect_rust;
#[path = "languages/ruby/ruby_erb.rs"]
pub mod ruby_erb;
#[path = "languages/ruby/ruby_hanami.rs"]
pub mod ruby_hanami;
#[path = "languages/ruby/ruby_marshal.rs"]
pub mod ruby_marshal;
#[path = "languages/ruby/ruby_rails.rs"]
pub mod ruby_rails;
#[path = "languages/ruby/ruby_routes.rs"]
pub mod ruby_routes;
#[path = "languages/ruby/ruby_sinatra.rs"]
pub mod ruby_sinatra;
#[path = "languages/rust/rust_actix.rs"]
pub mod rust_actix;
#[path = "languages/rust/rust_axum.rs"]
pub mod rust_axum;
#[path = "languages/rust/rust_rocket.rs"]
pub mod rust_rocket;
#[path = "languages/rust/rust_routes.rs"]
pub mod rust_routes;
#[path = "languages/rust/rust_warp.rs"]
pub mod rust_warp;
#[path = "scheduled/scheduled_celery.rs"]
pub mod scheduled_celery;
#[path = "scheduled/scheduled_cron.rs"]
pub mod scheduled_cron;
#[path = "scheduled/scheduled_quartz.rs"]
pub mod scheduled_quartz;
#[path = "scheduled/scheduled_sidekiq.rs"]
pub mod scheduled_sidekiq;
#[path = "message_brokers/sqs_java.rs"]
pub mod sqs_java;
#[path = "message_brokers/sqs_node.rs"]
pub mod sqs_node;
#[path = "message_brokers/sqs_python.rs"]
pub mod sqs_python;
#[path = "websocket/websocket_actioncable.rs"]
pub mod websocket_actioncable;
#[path = "websocket/websocket_channels.rs"]
pub mod websocket_channels;
#[path = "websocket/websocket_socketio.rs"]
pub mod websocket_socketio;
#[path = "websocket/websocket_ws.rs"]
pub mod websocket_ws;
#[path = "xpath/xpath_java.rs"]
pub mod xpath_java;
#[path = "xpath/xpath_js.rs"]
pub mod xpath_js;
#[path = "xpath/xpath_php.rs"]
pub mod xpath_php;
#[path = "xpath/xpath_python.rs"]
pub mod xpath_python;
#[path = "xxe/xxe_go.rs"]
pub mod xxe_go;
#[path = "xxe/xxe_java.rs"]
pub mod xxe_java;
#[path = "xxe/xxe_php.rs"]
pub mod xxe_php;
#[path = "xxe/xxe_python.rs"]
pub mod xxe_python;
#[path = "xxe/xxe_ruby.rs"]
pub mod xxe_ruby;

pub use crypto_go::CryptoGoAdapter;
pub use crypto_java::CryptoJavaAdapter;
pub use crypto_js::CryptoJsAdapter;
pub use crypto_php::CryptoPhpAdapter;
pub use crypto_python::CryptoPythonAdapter;
pub use crypto_ruby::CryptoRubyAdapter;
pub use crypto_rust::CryptoRustAdapter;
pub use data_exfil_go::DataExfilGoAdapter;
pub use data_exfil_java::DataExfilJavaAdapter;
pub use data_exfil_js::DataExfilJsAdapter;
pub use data_exfil_php::DataExfilPhpAdapter;
pub use data_exfil_python::DataExfilPythonAdapter;
pub use data_exfil_ruby::DataExfilRubyAdapter;
pub use data_exfil_rust::DataExfilRustAdapter;
pub use go_chi::GoChiAdapter;
pub use go_echo::GoEchoAdapter;
pub use go_fiber::GoFiberAdapter;
pub use go_gin::GoGinAdapter;
pub use graphql_apollo::GraphqlApolloAdapter;
pub use graphql_gqlgen::GraphqlGqlgenAdapter;
pub use graphql_graphene::GraphqlGrapheneAdapter;
pub use graphql_juniper::GraphqlJuniperAdapter;
pub use graphql_relay::GraphqlRelayAdapter;
pub use header_go::HeaderGoAdapter;
pub use header_java::HeaderJavaAdapter;
pub use header_js::HeaderJsAdapter;
pub use header_php::HeaderPhpAdapter;
pub use header_python::HeaderPythonAdapter;
pub use header_ruby::HeaderRubyAdapter;
pub use header_rust::HeaderRustAdapter;
pub use java_deserialize::JavaDeserializeAdapter;
pub use java_micronaut::JavaMicronautAdapter;
pub use java_quarkus::JavaQuarkusAdapter;
pub use java_servlet::JavaServletAdapter;
pub use java_spring::JavaSpringAdapter;
pub use java_thymeleaf::JavaThymeleafAdapter;
pub use js_express::JsExpressAdapter;
pub use js_fastify::JsFastifyAdapter;
pub use js_handlebars::JsHandlebarsAdapter;
pub use js_koa::JsKoaAdapter;
pub use js_nest::{JsNestAdapter, TsNestAdapter};
pub use kafka_java::KafkaJavaAdapter;
pub use kafka_python::KafkaPythonAdapter;
pub use ldap_php::LdapPhpAdapter;
pub use ldap_python::LdapPythonAdapter;
pub use ldap_spring::LdapSpringAdapter;
pub use middleware_django::MiddlewareDjangoAdapter;
pub use middleware_express::MiddlewareExpressAdapter;
pub use middleware_laravel::MiddlewareLaravelAdapter;
pub use middleware_rails::MiddlewareRailsAdapter;
pub use middleware_spring::MiddlewareSpringAdapter;
pub use migration_django::MigrationDjangoAdapter;
pub use migration_flask::MigrationFlaskAdapter;
pub use migration_flyway::MigrationFlywayAdapter;
pub use migration_go_migrate::MigrationGoMigrateAdapter;
pub use migration_knex::MigrationKnexAdapter;
pub use migration_laravel::MigrationLaravelAdapter;
pub use migration_liquibase::MigrationLiquibaseAdapter;
pub use migration_prisma::MigrationPrismaAdapter;
pub use migration_rails::MigrationRailsAdapter;
pub use migration_refinery::MigrationRefineryAdapter;
pub use migration_sequelize::MigrationSequelizeAdapter;
pub use migration_sqlx::MigrationSqlxAdapter;
pub use nats_go::NatsGoAdapter;
pub use php_codeigniter::PhpCodeIgniterAdapter;
pub use php_laravel::PhpLaravelAdapter;
pub use php_symfony::PhpSymfonyAdapter;
pub use php_twig::PhpTwigAdapter;
pub use php_unserialize::PhpUnserializeAdapter;
pub use pp_json_deep_assign::{PpJsonDeepAssignJsAdapter, PpJsonDeepAssignTsAdapter};
pub use pp_lodash_merge::{PpLodashMergeJsAdapter, PpLodashMergeTsAdapter};
pub use pp_object_assign::{PpObjectAssignJsAdapter, PpObjectAssignTsAdapter};
pub use pubsub_go::PubsubGoAdapter;
pub use pubsub_python::PubsubPythonAdapter;
pub use python_django::PythonDjangoAdapter;
pub use python_fastapi::PythonFastApiAdapter;
pub use python_flask::PythonFlaskAdapter;
pub use python_jinja2::PythonJinja2Adapter;
pub use python_pickle::PythonPickleAdapter;
pub use python_starlette::PythonStarletteAdapter;
pub use rabbit_java::RabbitJavaAdapter;
pub use rabbit_python::RabbitPythonAdapter;
pub use redirect_go::RedirectGoAdapter;
pub use redirect_java::RedirectJavaAdapter;
pub use redirect_js::RedirectJsAdapter;
pub use redirect_php::RedirectPhpAdapter;
pub use redirect_python::RedirectPythonAdapter;
pub use redirect_ruby::RedirectRubyAdapter;
pub use redirect_rust::RedirectRustAdapter;
pub use ruby_erb::RubyErbAdapter;
pub use ruby_hanami::RubyHanamiAdapter;
pub use ruby_marshal::RubyMarshalAdapter;
pub use ruby_rails::RubyRailsAdapter;
pub use ruby_sinatra::RubySinatraAdapter;
pub use rust_actix::RustActixAdapter;
pub use rust_axum::RustAxumAdapter;
pub use rust_rocket::RustRocketAdapter;
pub use rust_warp::RustWarpAdapter;
pub use scheduled_celery::ScheduledCeleryAdapter;
pub use scheduled_cron::ScheduledCronAdapter;
pub use scheduled_quartz::ScheduledQuartzAdapter;
pub use scheduled_sidekiq::ScheduledSidekiqAdapter;
pub use sqs_java::SqsJavaAdapter;
pub use sqs_node::SqsNodeAdapter;
pub use sqs_python::SqsPythonAdapter;
pub use websocket_actioncable::WebsocketActionCableAdapter;
pub use websocket_channels::WebsocketChannelsAdapter;
pub use websocket_socketio::WebsocketSocketIoAdapter;
pub use websocket_ws::WebsocketWsAdapter;
pub use xpath_java::XpathJavaAdapter;
pub use xpath_js::XpathJsAdapter;
pub use xpath_php::XpathPhpAdapter;
pub use xpath_python::XpathPythonAdapter;
pub use xxe_go::XxeGoAdapter;
pub use xxe_java::XxeJavaAdapter;
pub use xxe_php::XxePhpAdapter;
pub use xxe_python::XxePythonAdapter;
pub use xxe_ruby::XxeRubyAdapter;

use crate::dynamic::framework::{MiddlewareShape, auth_markers};
use crate::symbol::Lang;

/// True when any callee in `summary.callees` matches `predicate`.
fn any_callee_matches(
    summary: &crate::summary::FuncSummary,
    predicate: impl Fn(&str) -> bool,
) -> bool {
    summary.callees.iter().any(|c| predicate(c.name.as_str()))
}

/// Use SSA receiver facts, when available, to reject permissive callee
/// matches whose receiver is known to belong to a different runtime.
///
/// Adapters still accept source-only matches and call sites without typed
/// receiver facts. A typed incompatible receiver is stronger evidence than a
/// broad method name such as `send`, `poll`, `process`, or `receive`.
fn typed_receiver_facts_allow(
    summary: &crate::summary::FuncSummary,
    ssa_summary: Option<&crate::summary::ssa_summary::SsaFuncSummary>,
    callee_pred: impl Fn(&str) -> bool,
    container_pred: impl Fn(&str) -> bool,
) -> bool {
    let Some(ssa_summary) = ssa_summary else {
        return true;
    };
    for site in &summary.callees {
        if !callee_pred(site.name.as_str()) || site.receiver.is_none() {
            continue;
        }
        let Some(container) = ssa_summary
            .typed_call_receivers
            .iter()
            .find(|(ord, _)| *ord == site.ordinal)
            .map(|(_, container)| container.as_str())
        else {
            continue;
        };
        if !container_pred(container) {
            return false;
        }
    }
    true
}

/// Walk a broker consumer source file and collect validator /
/// middleware names attached around the consumer setup.
///
/// The Phase 20 broker adapters all stamp [`EntryKind::MessageHandler`]
/// bindings, but the protective layer vocabulary is language-wide: JSON
/// schema validators, Spring AMQP interceptors, SQS middleware stacks, and
/// Go payload validators should be reported uniformly regardless of broker.
/// This helper keeps that matching in one place and intentionally returns
/// only names recognised by the verifier-side auth marker registry.
fn collect_message_middleware(
    lang: Lang,
    root: tree_sitter::Node<'_>,
    bytes: &[u8],
) -> Vec<MiddlewareShape> {
    let mut out = Vec::new();
    walk_message_middleware(lang, root, bytes, &mut out);
    out
}

fn walk_message_middleware(
    lang: Lang,
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    out: &mut Vec<MiddlewareShape>,
) {
    match node.kind() {
        "call"
        | "call_expression"
        | "method_call"
        | "method_invocation"
        | "object_creation_expression"
        | "decorator"
        | "annotation"
        | "marker_annotation" => {
            inspect_message_middleware_node(lang, node, bytes, out);
        }
        _ => {}
    }
    let mut cur = node.walk();
    for child in node.children(&mut cur) {
        walk_message_middleware(lang, child, bytes, out);
    }
}

fn inspect_message_middleware_node(
    lang: Lang,
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    out: &mut Vec<MiddlewareShape>,
) {
    let text = node.utf8_text(bytes).unwrap_or("");
    if matches!(
        node.kind(),
        "decorator" | "annotation" | "marker_annotation"
    ) {
        push_annotation_candidates(lang, text, out);
        return;
    }

    let callee = message_call_callee(node, bytes).unwrap_or_default();
    push_candidate_if_protective(lang, &callee, out);
    if !is_message_middleware_site(&callee, text) {
        return;
    }
    push_tokens_if_protective(lang, text, out);
}

fn message_call_callee(node: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    if let Some(function) = node.child_by_field_name("function") {
        return function.utf8_text(bytes).ok().map(|s| s.trim().to_owned());
    }
    if let Some(name) = node.child_by_field_name("name") {
        return name.utf8_text(bytes).ok().map(|s| s.trim().to_owned());
    }
    if let Some(ty) = node.child_by_field_name("type") {
        return ty.utf8_text(bytes).ok().map(|s| s.trim().to_owned());
    }
    None
}

fn is_message_middleware_site(callee: &str, text: &str) -> bool {
    let last = last_message_segment(callee);
    let text_lc = text.to_ascii_lowercase();
    let callee_lc = callee.to_ascii_lowercase();

    matches!(
        last,
        "batch_processor"
            | "sqs_batch_processor"
            | "middleware"
            | "middlewareStack"
            | "setErrorHandler"
            | "setCommonErrorHandler"
            | "setRecordInterceptor"
            | "setBatchInterceptor"
            | "setAdviceChain"
            | "setAfterReceivePostProcessors"
            | "setMessageConverter"
            | "setValidator"
            | "withValidator"
            | "withMessageValidator"
            | "UseMiddleware"
            | "QueueSubscribe"
    ) || ((last == "add" || last == "use") && callee_lc.contains("middlewarestack"))
        || text_lc.contains("validationrules")
        || text_lc.contains("validator")
        || text_lc.contains("interceptor")
        || text_lc.contains("middlewarestack")
        || text_lc.contains("errorhandler")
        || text_lc.contains("deadletter")
        || text_lc.contains("dlq")
        || text_lc.contains("visibilitytimeout")
        || text_lc.contains("visibility_timeout")
        || text_lc.contains("queuegroup")
        || text_lc.contains("queue_group")
}

fn push_annotation_candidates(lang: Lang, text: &str, out: &mut Vec<MiddlewareShape>) {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix('@')
        && let Some(name) = rest
            .split(|ch: char| !is_message_name_char(ch))
            .find(|part| !part.is_empty())
    {
        if lang == Lang::Java {
            push_candidate_if_protective(lang, &format!("@{name}"), out);
        }
        push_candidate_if_protective(lang, name, out);
    }
    push_tokens_if_protective(lang, trimmed, out);
}

fn push_tokens_if_protective(lang: Lang, text: &str, out: &mut Vec<MiddlewareShape>) {
    let mut token = String::new();
    for ch in text.chars() {
        if is_message_name_char(ch) {
            token.push(ch);
        } else if !token.is_empty() {
            push_candidate_if_protective(lang, &token, out);
            token.clear();
        }
    }
    if !token.is_empty() {
        push_candidate_if_protective(lang, &token, out);
    }
}

fn is_message_name_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '!')
}

fn push_candidate_if_protective(lang: Lang, candidate: &str, out: &mut Vec<MiddlewareShape>) {
    for name in candidate_variants(candidate) {
        if is_message_setup_method(&name) {
            continue;
        }
        if auth_markers::is_protective(lang, &name) && !out.iter().any(|m| m.name == name) {
            out.push(MiddlewareShape { name });
        }
    }
}

fn is_message_setup_method(name: &str) -> bool {
    matches!(
        last_message_segment(name),
        "add"
            | "use"
            | "setErrorHandler"
            | "setCommonErrorHandler"
            | "setRecordInterceptor"
            | "setBatchInterceptor"
            | "setAdviceChain"
            | "setAfterReceivePostProcessors"
            | "setMessageConverter"
            | "setValidator"
            | "withValidator"
            | "withMessageValidator"
            | "UseMiddleware"
    )
}

fn candidate_variants(candidate: &str) -> Vec<String> {
    let trimmed = candidate
        .trim()
        .trim_matches(|ch| matches!(ch, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}'));
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = vec![trimmed.to_owned()];
    let last = last_message_segment(trimmed);
    if last != trimmed {
        out.push(last.to_owned());
    }
    out
}

fn last_message_segment(name: &str) -> &str {
    name.rsplit(['.', ':', '/', '\\', '#'])
        .find(|segment| !segment.is_empty())
        .unwrap_or(name)
}

/// True when any callee in `summary.callees` matches `name_pred` AND
/// (its receiver matches `receiver_pred` OR its receiver is `None`).
///
/// Used by adapters where the callee name is ambiguous (e.g. Go's bare
/// `Set` / `Add` collides with `url.Values.Set`, Rust's `insert` collides
/// with `BTreeMap::insert`) and the receiver text provides the only
/// non-type-aware discriminator.
///
/// Receivers of `None` fall through to acceptance to preserve backward
/// compatibility with synthetic unit-test summaries built via
/// `CalleeSite::bare(...)` and with adapters whose callees are free
/// functions (no receiver).  Real CFG-derived callees populate
/// `CalleeSite.receiver` whenever the call is a method invocation, so
/// the gate engages on production scans.
fn any_callee_matches_with_receiver(
    summary: &crate::summary::FuncSummary,
    name_pred: impl Fn(&str) -> bool,
    receiver_pred: impl Fn(&str) -> bool,
) -> bool {
    summary.callees.iter().any(|c| {
        if !name_pred(c.name.as_str()) {
            return false;
        }
        match c.receiver.as_deref() {
            Some(r) => receiver_pred(r),
            None => true,
        }
    })
}

/// True when `arg_text` resolves to a function parameter whose 0-based
/// index participates in taint flow — either listed in
/// `summary.tainted_sink_params` (param reaches an internal sink) or
/// `summary.propagating_params` (param flows to the return value).
///
/// Used by the Phase 04 SSTI / Phase 05 XXE / Phase 06 LDAP adapters to
/// reject substring matches in comments by confirming the call's first
/// argument is a real tainted variable rather than a string literal or
/// an unrelated local.
///
/// Per-language sigil stripping covers PHP (`$x`), Ruby (`@x`), and
/// Java/Python/JS (no sigil).  Leading whitespace is also trimmed so
/// adapters can pass the raw `utf8_text` of the argument node.
pub(super) fn arg_is_tainted_param(summary: &crate::summary::FuncSummary, arg_text: &str) -> bool {
    fn strip(s: &str) -> &str {
        s.trim()
            .trim_start_matches('$')
            .trim_start_matches('@')
            .trim_start_matches('&')
    }
    let needle = strip(arg_text);
    let Some(idx) = summary.param_names.iter().position(|p| strip(p) == needle) else {
        return false;
    };
    summary.tainted_sink_params.contains(&idx) || summary.propagating_params.contains(&idx)
}

/// True when any descendant identifier in `node`'s subtree resolves to
/// a function parameter whose 0-based index participates in taint flow
/// (same membership rule as [`arg_is_tainted_param`]).
///
/// Used by Phase 07 XPath adapters where the sink call's expression
/// argument is typically a concat (`"//user[@name='" + name + "'"`)
/// rather than a bare identifier — the walker collects every
/// identifier-shaped leaf and checks each against the summary's
/// tainted-param set.  Pure-literal expressions and concats over
/// unrelated locals fall through.
///
/// `function_scope` is the enclosing function-body subtree.  When a
/// direct identifier in `node` is not itself a tainted param, the
/// walker chases its local assignment within `function_scope` and
/// inspects the RHS for tainted-param references (one hop, enough to
/// cover the common `expr = "..." + name + "..."; eval(expr)` shape
/// without dragging full intra-procedural data flow into the
/// adapter).
pub(super) fn subtree_contains_tainted_param(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    summary: &crate::summary::FuncSummary,
    function_scope: Option<tree_sitter::Node<'_>>,
) -> bool {
    if summary.tainted_sink_params.is_empty() && summary.propagating_params.is_empty() {
        return false;
    }
    let mut hit = false;
    walk_for_param(node, bytes, summary, function_scope, &mut hit);
    hit
}

fn walk_for_param(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    summary: &crate::summary::FuncSummary,
    function_scope: Option<tree_sitter::Node<'_>>,
    hit: &mut bool,
) {
    if *hit {
        return;
    }
    if matches!(
        node.kind(),
        "identifier"
            | "variable_name"
            | "simple_identifier"
            | "name"
            | "type_identifier"
            | "scoped_identifier"
            | "field_identifier"
            | "property_identifier"
    ) && let Ok(text) = node.utf8_text(bytes)
    {
        if arg_is_tainted_param(summary, text) {
            *hit = true;
            return;
        }
        if let Some(scope) = function_scope
            && let Some(rhs) = find_local_assignment_rhs(scope, bytes, text)
        {
            let mut inner = false;
            walk_for_param_no_chase(rhs, bytes, summary, &mut inner);
            if inner {
                *hit = true;
                return;
            }
        }
    }
    let mut cur = node.walk();
    for child in node.children(&mut cur) {
        walk_for_param(child, bytes, summary, function_scope, hit);
    }
}

fn walk_for_param_no_chase(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    summary: &crate::summary::FuncSummary,
    hit: &mut bool,
) {
    if *hit {
        return;
    }
    if matches!(
        node.kind(),
        "identifier"
            | "variable_name"
            | "simple_identifier"
            | "name"
            | "type_identifier"
            | "scoped_identifier"
            | "field_identifier"
            | "property_identifier"
    ) && let Ok(text) = node.utf8_text(bytes)
        && arg_is_tainted_param(summary, text)
    {
        *hit = true;
        return;
    }
    let mut cur = node.walk();
    for child in node.children(&mut cur) {
        walk_for_param_no_chase(child, bytes, summary, hit);
    }
}

fn find_local_assignment_rhs<'a>(
    scope: tree_sitter::Node<'a>,
    bytes: &[u8],
    name: &str,
) -> Option<tree_sitter::Node<'a>> {
    fn strip(s: &str) -> &str {
        s.trim()
            .trim_start_matches('$')
            .trim_start_matches('@')
            .trim_start_matches('&')
    }
    let needle = strip(name);
    let mut hit: Option<tree_sitter::Node<'a>> = None;
    visit(scope, bytes, needle, &mut hit);
    return hit;

    fn visit<'a>(
        node: tree_sitter::Node<'a>,
        bytes: &[u8],
        needle: &str,
        hit: &mut Option<tree_sitter::Node<'a>>,
    ) {
        if hit.is_some() {
            return;
        }
        match node.kind() {
            // Python `expr = rhs` / Ruby `expr = rhs` /
            // JS `expr = rhs` (no `let`).
            "assignment" | "assignment_expression" => {
                let lhs = node
                    .child_by_field_name("left")
                    .or_else(|| node.named_child(0));
                let rhs = node
                    .child_by_field_name("right")
                    .or_else(|| node.named_child(1));
                if let (Some(lhs), Some(rhs)) = (lhs, rhs)
                    && let Ok(text) = lhs.utf8_text(bytes)
                    && strip_sigils(text) == needle
                {
                    *hit = Some(rhs);
                    return;
                }
            }
            // JS `let/const expr = rhs` / TS variant.
            "variable_declarator" => {
                let name_node = node
                    .child_by_field_name("name")
                    .or_else(|| node.named_child(0));
                let value = node
                    .child_by_field_name("value")
                    .or_else(|| node.named_child(1));
                if let (Some(n), Some(v)) = (name_node, value)
                    && let Ok(text) = n.utf8_text(bytes)
                    && strip_sigils(text) == needle
                {
                    *hit = Some(v);
                    return;
                }
            }
            // Java `Type expr = rhs;`.
            "local_variable_declaration" => {
                let mut cur = node.walk();
                for child in node.named_children(&mut cur) {
                    if child.kind() == "variable_declarator" {
                        let n = child
                            .child_by_field_name("name")
                            .or_else(|| child.named_child(0));
                        let v = child
                            .child_by_field_name("value")
                            .or_else(|| child.named_child(1));
                        if let (Some(n), Some(v)) = (n, v)
                            && let Ok(text) = n.utf8_text(bytes)
                            && strip_sigils(text) == needle
                        {
                            *hit = Some(v);
                            return;
                        }
                    }
                }
            }
            _ => {}
        }
        let mut cur = node.walk();
        for child in node.children(&mut cur) {
            visit(child, bytes, needle, hit);
        }
    }
}

pub(super) fn strip_sigils(s: &str) -> &str {
    s.trim()
        .trim_start_matches('$')
        .trim_start_matches('@')
        .trim_start_matches('&')
}

/// True when the source file visibly mitigates prototype-pollution
/// through a known guard pattern: a quoted `'__proto__'` / `"__proto__"`
/// comparison (canonical per-key filter), or a global
/// `Object.freeze(Object.prototype)` / `Object.seal(Object.prototype)`
/// mitigation. Used by the Phase 10 `pp-lodash-merge` /
/// `pp-object-assign` / `pp-json-deep-assign` adapters to skip binding
/// when the surrounding code already neutralises the gadget.
///
/// The quoted-string form deliberately excludes backtick-wrapped
/// `__proto__` in doc comments so fixtures that mention the key in
/// prose still bind correctly.
pub(super) fn source_filters_proto_keys(file_bytes: &[u8]) -> bool {
    const NEEDLES: &[&[u8]] = &[
        b"'__proto__'",
        b"\"__proto__\"",
        b"Object.freeze(Object.prototype",
        b"Object.seal(Object.prototype",
    ];
    NEEDLES
        .iter()
        .any(|n| file_bytes.windows(n.len()).any(|w| w == *n))
}
