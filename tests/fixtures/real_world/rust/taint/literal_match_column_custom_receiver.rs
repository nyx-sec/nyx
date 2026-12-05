use axum::extract::Path;

pub fn lookup(Path(raw): Path<SortLabel>) {
    let column = match raw.as_str() {
        "label" | "rating" => raw.to_string(),
        _ => String::from("label"),
    };
    let query = format!("select {} from ratings", column);
    let _ = sqlx::query(&query);
}

pub struct SortLabel {
    preview: String,
    requested: String,
}

impl SortLabel {
    fn as_str(&self) -> &str {
        &self.preview
    }

    fn to_string(&self) -> String {
        self.requested.clone()
    }
}
