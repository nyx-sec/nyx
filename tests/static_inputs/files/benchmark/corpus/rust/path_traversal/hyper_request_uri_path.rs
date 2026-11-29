// A hyper service handler: the request path comes from `req.uri()` on a
// formal typed `Request<Body>` and is joined onto the served root.

use hyper::{Body, Request, Response};
use std::path::PathBuf;

pub async fn handle(req: Request<Body>) -> Response<Body> {
    let path = req.uri().path().to_string();
    let file = PathBuf::from("/srv/www").join(&path[1..]);
    let body = tokio::fs::read(&file).await.unwrap_or_default();
    Response::new(Body::from(body))
}
