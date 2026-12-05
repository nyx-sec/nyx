// Twin of path_traversal/hyper_request_uri_path.rs: the joined path is
// canonicalized and checked against the served root before the read.

use hyper::{Body, Request, Response};
use std::path::PathBuf;

pub async fn handle(req: Request<Body>) -> Response<Body> {
    let path = req.uri().path().to_string();
    let root = PathBuf::from("/srv/www");
    let file = match tokio::fs::canonicalize(root.join(&path[1..])).await {
        Ok(p) => p,
        Err(_) => return Response::new(Body::empty()),
    };
    if !file.starts_with(&root) {
        return Response::new(Body::empty());
    }
    let body = tokio::fs::read(&file).await.unwrap_or_default();
    Response::new(Body::from(body))
}
