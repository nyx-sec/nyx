//! Rust web framework request sources.
//!
//! A formal typed as a framework's inbound request is a request receiver:
//! its accessors (`uri`, `match_info`, `param`, `query`, ...) are sources and
//! its server-state accessors (`app_data`, `state`, `data`, `extensions`)
//! are not.  Request extractor formals the file imports (`Path<T>`,
//! `web::Json<T>`) are sources; state extractors (`State`, `web::Data`) are
//! not.  Each vulnerable shape has a twin that reads server state into the
//! same sink.

use super::*;

fn reported(src: &str) -> bool {
    !analyse_src(src.as_bytes(), Lang::Rust).is_empty()
}

fn assert_pair(framework: &str, vulnerable: &str, safe: &str) {
    assert!(
        reported(vulnerable),
        "{framework}: a request read reaching the sink must be reported"
    );
    assert!(
        !reported(safe),
        "{framework}: a server state read must not be reported"
    );
}

#[test]
fn http_and_hyper_request_accessors() {
    assert_pair(
        "hyper",
        "use hyper::{Body, Request, Response};\n\
         pub async fn serve(req: Request<Body>) -> Response<Body> {\n\
             let name = req.uri().path().to_string();\n\
             let data = std::fs::read_to_string(&name).unwrap_or_default();\n\
             Response::new(Body::from(data))\n\
         }\n",
        "use hyper::{Body, Request, Response};\n\
         pub async fn serve(req: Request<Body>) -> Response<Body> {\n\
             let root = req.extensions().get::<String>().cloned().unwrap_or_default();\n\
             let data = std::fs::read_to_string(&root).unwrap_or_default();\n\
             Response::new(Body::from(data))\n\
         }\n",
    );
}

#[test]
fn axum_request_and_extractors() {
    assert_pair(
        "axum request",
        "use axum::extract::Request;\n\
         async fn handler(req: Request) -> String {\n\
             let q = req.uri().query().unwrap_or(\"\").to_string();\n\
             std::fs::read_to_string(&q).unwrap_or_default()\n\
         }\n",
        "use axum::extract::Request;\n\
         async fn handler(req: Request) -> String {\n\
             let root = req.extensions().get::<String>().cloned().unwrap_or_default();\n\
             std::fs::read_to_string(&root).unwrap_or_default()\n\
         }\n",
    );
    assert_pair(
        "axum extractors",
        "use axum::extract::{Path, State};\n\
         async fn handler(State(root): State<String>, Path(name): Path<String>) -> String {\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
        "use axum::extract::{Path, State};\n\
         async fn handler(State(root): State<String>, Path(name): Path<String>) -> String {\n\
             std::fs::read_to_string(&root).unwrap_or_default()\n\
         }\n",
    );
}

#[test]
fn actix_http_request_accessors_but_not_app_data() {
    assert_pair(
        "actix",
        "use actix_web::{HttpRequest, HttpResponse};\n\
         async fn show(req: HttpRequest) -> HttpResponse {\n\
             let name = req.match_info().get(\"name\").unwrap_or(\"\").to_string();\n\
             let body = std::fs::read_to_string(&name).unwrap_or_default();\n\
             HttpResponse::Ok().finish()\n\
         }\n",
        "use actix_web::{HttpRequest, HttpResponse};\n\
         async fn show(req: HttpRequest) -> HttpResponse {\n\
             let root = req.app_data::<String>().cloned().unwrap_or_default();\n\
             let body = std::fs::read_to_string(&root).unwrap_or_default();\n\
             HttpResponse::Ok().finish()\n\
         }\n",
    );
    assert_pair(
        "actix extractors",
        "use actix_web::{web, HttpResponse};\n\
         async fn show(root: web::Data<String>, name: web::Path<String>) -> HttpResponse {\n\
             let body = std::fs::read_to_string(name.into_inner()).unwrap_or_default();\n\
             HttpResponse::Ok().finish()\n\
         }\n",
        "use actix_web::{web, HttpResponse};\n\
         async fn show(root: web::Data<String>, name: web::Path<String>) -> HttpResponse {\n\
             let body = std::fs::read_to_string(root.as_str()).unwrap_or_default();\n\
             HttpResponse::Ok().finish()\n\
         }\n",
    );
    // `head()` is read for the peer address and method, which carry no
    // payload; the URI and headers have their own accessors.
    assert!(
        !reported(
            "use actix_web::{HttpRequest, HttpResponse};\n\
             async fn show(req: HttpRequest) -> HttpResponse {\n\
                 let addr = req.head().peer_addr.map(|a| a.to_string()).unwrap_or_default();\n\
                 let body = std::fs::read_to_string(&addr).unwrap_or_default();\n\
                 HttpResponse::Ok().finish()\n\
             }\n"
        ),
        "actix: the peer address read through head() is not request data"
    );
}

#[test]
fn tide_request_param_but_not_state() {
    assert_pair(
        "tide",
        "use tide::Request;\n\
         async fn file(req: Request<String>) -> tide::Result<String> {\n\
             let name = req.param(\"name\")?.to_string();\n\
             let body = std::fs::read_to_string(&name)?;\n\
             Ok(body)\n\
         }\n",
        "use tide::Request;\n\
         async fn file(req: Request<String>) -> tide::Result<String> {\n\
             let root = req.state().clone();\n\
             let body = std::fs::read_to_string(&root)?;\n\
             Ok(body)\n\
         }\n",
    );
}

#[test]
fn poem_request_uri_but_not_data() {
    assert_pair(
        "poem",
        "use poem::{handler, Request};\n\
         #[handler]\n\
         fn file(req: &Request) -> String {\n\
             let name = req.uri().path().to_string();\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
        "use poem::{handler, Request};\n\
         #[handler]\n\
         fn file(req: &Request) -> String {\n\
             let root = req.data::<String>().cloned().unwrap_or_default();\n\
             std::fs::read_to_string(&root).unwrap_or_default()\n\
         }\n",
    );
}

#[test]
fn salvo_request_query_but_not_depot() {
    assert_pair(
        "salvo",
        "use salvo::prelude::*;\n\
         #[handler]\n\
         async fn file(req: &mut Request, depot: &mut Depot, res: &mut Response) {\n\
             let name: String = req.query(\"name\").unwrap_or_default();\n\
             let body = std::fs::read_to_string(&name).unwrap_or_default();\n\
             res.render(body);\n\
         }\n",
        "use salvo::prelude::*;\n\
         #[handler]\n\
         async fn file(req: &mut Request, depot: &mut Depot, res: &mut Response) {\n\
             let root: String = depot.get::<String>(\"root\").cloned().unwrap_or_default();\n\
             let body = std::fs::read_to_string(&root).unwrap_or_default();\n\
             res.render(body);\n\
         }\n",
    );
}

#[test]
fn rocket_request_query_value_but_not_managed_state() {
    assert_pair(
        "rocket",
        "use rocket::request::Request;\n\
         fn file(req: &Request<'_>) -> String {\n\
             let name: String = req.query_value(\"name\").and_then(|r| r.ok()).unwrap_or_default();\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
        "use rocket::request::Request;\n\
         fn file(req: &Request<'_>) -> String {\n\
             let root: String = req.rocket().state::<String>().cloned().unwrap_or_default();\n\
             std::fs::read_to_string(&root).unwrap_or_default()\n\
         }\n",
    );
}

#[test]
fn tonic_request_message_but_not_extensions() {
    assert_pair(
        "tonic",
        "use tonic::{Request, Response, Status};\n\
         async fn read_file(request: Request<FileRequest>) -> Result<Response<String>, Status> {\n\
             let msg = request.into_inner();\n\
             let body = std::fs::read_to_string(&msg.path).unwrap_or_default();\n\
             Ok(Response::new(body))\n\
         }\n",
        "use tonic::{Request, Response, Status};\n\
         async fn read_file(request: Request<FileRequest>) -> Result<Response<String>, Status> {\n\
             let root = request.extensions().get::<String>().cloned().unwrap_or_default();\n\
             let body = std::fs::read_to_string(&root).unwrap_or_default();\n\
             Ok(Response::new(body))\n\
         }\n",
    );
}

#[test]
fn lambda_http_request_path_but_not_lambda_context() {
    assert_pair(
        "lambda_http",
        "use lambda_http::{Request, RequestExt};\n\
         async fn function_handler(event: Request) -> String {\n\
             let name = event.raw_http_path().to_string();\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
        "use lambda_http::{Request, RequestExt};\n\
         async fn function_handler(event: Request) -> String {\n\
             let root = event.lambda_context().env_config.function_name.clone();\n\
             std::fs::read_to_string(&root).unwrap_or_default()\n\
         }\n",
    );
}

#[test]
fn ntex_http_request_path_but_not_app_state() {
    assert_pair(
        "ntex",
        "use ntex::web::{self, HttpRequest};\n\
         async fn file(req: HttpRequest) -> String {\n\
             let name = req.path().to_string();\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
        "use ntex::web::{self, HttpRequest};\n\
         async fn file(req: HttpRequest) -> String {\n\
             let root = req.app_state::<String>().cloned().unwrap_or_default();\n\
             std::fs::read_to_string(&root).unwrap_or_default()\n\
         }\n",
    );
}

/// A project's own `Request` type, a client request and an unimported name
/// are not inbound requests, whatever their accessors are called.
#[test]
fn own_and_client_request_types_are_not_sources() {
    for src in [
        "pub struct Request { pub path: String }\n\
         impl Request { pub fn path(&self) -> &str { &self.path } }\n\
         pub fn load(req: &Request) -> String {\n\
             std::fs::read_to_string(req.path()).unwrap_or_default()\n\
         }\n",
        "use reqwest::Request;\n\
         pub fn load(req: &Request) -> String {\n\
             std::fs::read_to_string(req.url().path()).unwrap_or_default()\n\
         }\n",
        "use crate::protocol::Request;\n\
         pub fn load(req: &Request) -> String {\n\
             std::fs::read_to_string(req.param(\"name\")).unwrap_or_default()\n\
         }\n",
    ] {
        assert!(!reported(src), "{src}");
    }
}

/// Findings of `src` scanned as a file of a project whose `Cargo.toml` names
/// actix-web, with that framework's label rules active.
fn reported_in_actix_project(src: &str) -> bool {
    use crate::utils::project::{DetectedFramework, FrameworkContext};
    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::ActixWeb],
        ..Default::default()
    };
    let rules = crate::labels::LangAnalysisRules {
        extra_labels: crate::labels::framework_rules_for_lang_pub("rust", &ctx),
        terminators: vec![],
        event_handlers: vec![],
        frameworks: ctx.frameworks.clone(),
    };
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = crate::cfg::build_cfg(&tree, src.as_bytes(), "rust", "test.rs", Some(&rules));
    !analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Rust,
        "test.rs",
        &[],
        Some(&rules.extra_labels),
    )
    .is_empty()
}

/// In an actix-web project an `HttpRequest` reached through a prelude glob
/// is still a request receiver, but the object as a whole is not request
/// data: `app_data` is the application's own state.
#[test]
fn actix_project_http_request_is_a_receiver_not_a_whole_source() {
    assert!(reported_in_actix_project(
        "use crate::prelude::*;\n\
         async fn show(req: HttpRequest) -> String {\n\
             let name = req.query_string().to_string();\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
    ));
    assert!(!reported_in_actix_project(
        "use crate::prelude::*;\n\
         async fn show(req: HttpRequest) -> String {\n\
             let root = req.app_data::<String>().cloned().unwrap_or_default();\n\
             std::fs::read_to_string(&root).unwrap_or_default()\n\
         }\n",
    ));
}

/// A JSON response is not an HTML sink (its content type is
/// `application/json`), while a raw body still is.
#[test]
fn actix_json_response_is_not_an_html_sink() {
    assert!(reported_in_actix_project(
        "use actix_web::{web, HttpResponse};\n\
         async fn echo(q: web::Query<String>) -> HttpResponse {\n\
             let html = format!(\"<p>{}</p>\", q.into_inner());\n\
             HttpResponse::Ok().content_type(\"text/html\").body(html)\n\
         }\n",
    ));
    assert!(!reported_in_actix_project(
        "use actix_web::{web, HttpResponse};\n\
         async fn echo(q: web::Query<String>) -> HttpResponse {\n\
             let name = q.into_inner();\n\
             HttpResponse::Ok().json(name)\n\
         }\n",
    ));
}

/// Request accessors are plain user input, so forwarding them is not a
/// disclosure; header and cookie reads keep their sensitive kinds.
#[test]
fn request_accessor_source_kinds() {
    use crate::labels::{SourceKind, infer_source_kind};
    for callee in [
        "req.uri",
        "req.match_info",
        "req.connection_info",
        "request.into_inner",
        "req.into_parts",
        "event.raw_http_path",
        "req.param",
        "req.query_string",
    ] {
        assert_eq!(
            infer_source_kind(Cap::all(), callee),
            SourceKind::UserInput,
            "{callee}"
        );
    }
    assert_eq!(
        infer_source_kind(Cap::all(), "req.header"),
        SourceKind::Header
    );
    assert_eq!(
        infer_source_kind(Cap::all(), "req.cookie"),
        SourceKind::Cookie
    );
}

/// The source of an extractor formal keeps the extractor's proven type: a
/// `Path<u32>` is a number, while a tuple extractor is not typed by one of
/// its elements.
#[test]
fn extractor_sources_keep_their_proven_type() {
    assert!(!reported(
        "use axum::extract::Path;\n\
         async fn show(Path(id): Path<u32>) -> String {\n\
             std::fs::read_to_string(format!(\"/srv/{}\", id)).unwrap_or_default()\n\
         }\n",
    ));
    assert!(reported(
        "use axum::extract::Path;\n\
         async fn show(Path((id, name)): Path<(u32, String)>) -> String {\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
    ));
}

/// A request formal rebound to an unrelated value is no longer the request:
/// `req.path()` after `let req = Job { .. }`, in a `for` loop over jobs, in an
/// `if let` over another value, or in a closure whose own formal is `req`.
#[test]
fn rebound_request_formal_is_not_a_receiver() {
    let job = "pub struct Job { path: String }\n\
               impl Job { pub fn path(&self) -> &str { &self.path } }\n";
    for body in [
        "let req = Job { path: String::from(\"/srv/a.txt\") };\n\
         let _ = std::fs::read_to_string(req.path());\n",
        "for req in jobs.iter() { let _ = std::fs::read_to_string(req.path()); }\n",
        "if let Some(req) = jobs.first() { let _ = std::fs::read_to_string(req.path()); }\n",
        "jobs.iter().for_each(|req| { let _ = std::fs::read_to_string(req.path()); });\n",
    ] {
        let src = format!(
            "use actix_web::HttpRequest;\n{job}\
             pub async fn run(req: HttpRequest, jobs: Vec<Job>) {{\n\
                 let _ = req.method();\n{body}}}\n"
        );
        assert!(!reported(&src), "{src}");
    }
    // Rebinding the request to itself or to its own message keeps its data.
    assert!(reported(
        "use actix_web::HttpRequest;\n\
         pub async fn show(req: HttpRequest) -> String {\n\
             let req = req;\n\
             let name = req.match_info().query(\"name\").to_string();\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
    ));
    assert!(reported(
        "use tonic::{Request, Response, Status};\n\
         pub struct FileRequest { pub path: String }\n\
         async fn read_file(request: Request<FileRequest>) -> Result<Response<String>, Status> {\n\
             let request = request.into_inner();\n\
             let body = std::fs::read_to_string(&request.path).unwrap_or_default();\n\
             Ok(Response::new(body))\n\
         }\n",
    ));
}

/// A type the file defines itself shadows a framework glob import.
#[test]
fn own_type_beside_a_framework_glob_is_not_a_request() {
    assert!(!reported(
        "use salvo::prelude::*;\n\
         pub struct Request { pub path: String }\n\
         impl Request { pub fn param(&self, _n: &str) -> Option<String> { Some(self.path.clone()) } }\n\
         pub fn load(req: &Request) -> String {\n\
             std::fs::read_to_string(req.param(\"x\").unwrap_or_default()).unwrap_or_default()\n\
         }\n",
    ));
}

/// Accessor reads written the way rustfmt and the framework docs write them:
/// a chain broken before its first method, and a turbofish selecting the
/// parsed type.  A turbofish naming a number reads a number.
#[test]
fn formatted_and_turbofish_accessor_reads_are_sources() {
    assert!(!reported(
        "use salvo::prelude::*;\n\
         #[handler]\n\
         async fn item(req: &mut Request, res: &mut Response) {\n\
             let id = req.query::<i64>(\"id\").unwrap_or(0);\n\
             let body = std::fs::read_to_string(format!(\"/srv/{}.json\", id)).unwrap_or_default();\n\
             res.render(body);\n\
         }\n",
    ));
    assert!(reported(
        "use actix_web::HttpRequest;\n\
         pub async fn show(req: HttpRequest) -> String {\n\
             let name = req\n\
                 .match_info()\n\
                 .query(\"name\")\n\
                 .to_string();\n\
             std::fs::read_to_string(&name).unwrap_or_default()\n\
         }\n",
    ));
    assert!(reported(
        "use salvo::prelude::*;\n\
         #[handler]\n\
         async fn file(req: &mut Request, res: &mut Response) {\n\
             let name = req.query::<String>(\"name\").unwrap_or_default();\n\
             let body = std::fs::read_to_string(&name).unwrap_or_default();\n\
             res.render(body);\n\
         }\n",
    ));
}

/// A plain request extractor passed on in an outbound request body is the
/// user's own data, not exfiltration; the same value used as the URL is
/// still SSRF.
#[test]
fn plain_extractor_forwarded_in_a_request_body_is_not_exfiltration() {
    assert!(!reported(
        "use axum::Json;\n\
         use serde_json::Value;\n\
         pub async fn forward(Json(body): Json<Value>) -> String {\n\
             let client = reqwest::Client::new();\n\
             let _ = client.post(\"http://images.internal/upload\").json(&body).send().await;\n\
             String::new()\n\
         }\n",
    ));
    assert!(reported(
        "use axum::Json;\n\
         use serde_json::Value;\n\
         pub async fn forward(Json(body): Json<Value>) -> String {\n\
             let url = body[\"url\"].as_str().unwrap_or_default().to_string();\n\
             let _ = reqwest::get(&url).await;\n\
             String::new()\n\
         }\n",
    ));
}
