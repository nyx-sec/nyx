use axum::extract::Path;

pub fn lookup(Path(raw): Path<String>) {
    let column = match raw.as_str() {
        "label" | "rating" => raw.as_str(),
        _ => "label",
    };
    let query = format!("select {}, {} from ratings", column, raw);
    let _ = sqlx::query(&query);
}
