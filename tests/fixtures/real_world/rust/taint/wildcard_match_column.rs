use axum::extract::Path;

pub fn lookup(Path(raw): Path<String>) {
    let column = match raw.as_str() {
        "label" | "rating" => "label",
        _ => raw.as_str(),
    };
    let query = format!("select {} from ratings", column);
    let _ = sqlx::query(&query);
}
