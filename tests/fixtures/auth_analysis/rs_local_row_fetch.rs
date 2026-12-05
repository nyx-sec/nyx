struct InboxRequest {
    names: std::collections::BTreeMap<String, String>,
}
impl InboxRequest {
    fn param(&self, name: &str) -> String {
        self.names.get(name).cloned().unwrap_or_default()
    }
}
type RowResult = Result<String, ::sqlx::Error>;

async fn lookup(pool: &::sqlx::PgPool, key: &str) -> RowResult {
    ::sqlx::query_scalar("SELECT title FROM notebooks WHERE id = $1").bind(key).fetch_one(pool).await
}
async fn caption(pool: &::sqlx::PgPool, key: &str) -> RowResult {
    ::sqlx::query_scalar("SELECT $1 FROM notebooks LIMIT 1").bind(key).fetch_one(pool).await
}
async fn db_get_label(key: &str) -> String {
    key.to_owned()
}

pub async fn handle(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let notebook_id = req.param("notebook_id");
    lookup(pool, &notebook_id).await
}
pub async fn constant(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let _notebook_id = req.param("notebook_id");
    lookup(pool, "public").await
}
pub async fn projection(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let notebook_id = req.param("notebook_id");
    caption(pool, &notebook_id).await
}
pub async fn local_value(req: &InboxRequest) -> String {
    let notebook_id = req.param("notebook_id");
    db_get_label(&notebook_id).await
}
pub fn discard(req: &InboxRequest, pool: &::sqlx::PgPool) {
    let notebook_id = req.param("notebook_id");
    let _pending = lookup(pool, &notebook_id);
}
pub async fn shadow(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let notebook_id = req.param("notebook_id");
    async fn lookup(_: &::sqlx::PgPool, _: &str) -> RowResult { Ok(String::new()) }
    lookup(pool, &notebook_id).await
}

async fn visible(pool: &::sqlx::PgPool, key: &str) -> RowResult {
    ::sqlx::query_scalar("SELECT title FROM notebooks WHERE id = $1 AND is_public = true").bind(key).fetch_one(pool).await
}
async fn echo(pool: &::sqlx::PgPool, key: &str) -> RowResult {
    ::sqlx::query_scalar("SELECT id FROM notebooks WHERE id = $1").bind(key).fetch_one(pool).await
}
pub async fn published(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let notebook_id = req.param("notebook_id");
    visible(pool, &notebook_id).await
}
pub async fn echo_key(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let notebook_id = req.param("notebook_id");
    echo(pool, &notebook_id).await
}
pub async fn ignore_result(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let notebook_id = req.param("notebook_id");
    let _row = lookup(pool, &notebook_id).await;
    Ok(String::new())
}
pub async fn return_result(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let notebook_id = req.param("notebook_id");
    let row = lookup(pool, &notebook_id).await?;
    Ok(row)
}
pub async fn replaced_id(req: &InboxRequest, pool: &::sqlx::PgPool) -> RowResult {
    let notebook_id = req.param("notebook_id");
    let notebook_id = String::from("catalog");
    lookup(pool, &notebook_id).await
}

pub async fn output_value(req: &InboxRequest, pool: &::sqlx::PgPool, output: &mut String) -> RowResult {
    let notebook_id = req.param("notebook_id");
    let row = lookup(pool, &notebook_id).await?;
    *output = row;
    Ok(String::new())
}
pub async fn output_cleared(req: &InboxRequest, pool: &::sqlx::PgPool, output: &mut String) -> RowResult {
    let notebook_id = req.param("notebook_id");
    let row = lookup(pool, &notebook_id).await?;
    *output = row;
    output.clear();
    Ok(String::new())
}
