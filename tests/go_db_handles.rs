mod common;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

#[test]
fn go_declared_handles_use_only_the_sql_text_argument() {
    let cases = [
        (
            "formal",
            "database/sql",
            "*store.DB",
            "handle.Query(value)",
            true,
        ),
        (
            "context",
            "database/sql",
            "*store.Conn",
            "handle.QueryRowContext(r.Context(), value)",
            true,
        ),
        (
            "txn",
            "database/sql",
            "*store.Tx",
            "handle.Exec(value)",
            true,
        ),
        (
            "local",
            "database/sql",
            "any",
            "var session *store.Tx = load(); session.Exec(value)",
            true,
        ),
        (
            "orm",
            "gorm.io/gorm",
            "*store.DB",
            "handle.Raw(value)",
            true,
        ),
        (
            "sqlx",
            "github.com/jmoiron/sqlx",
            "*store.DB",
            "handle.Get(&row, value)",
            true,
        ),
        (
            "bound",
            "database/sql",
            "*store.DB",
            "handle.Query(\"SELECT ?\", value)",
            false,
        ),
        (
            "prepared",
            "database/sql",
            "*store.Stmt",
            "handle.Exec(value)",
            false,
        ),
        (
            "similar",
            "example.org/other/sql",
            "*store.DB",
            "handle.Query(value)",
            false,
        ),
        (
            "inner",
            "database/sql",
            "*store.DB",
            "{ handle := local{}; handle.Query(value) }",
            false,
        ),
        (
            "expanded",
            "database/sql",
            "...*store.DB",
            "observe(handle, value)",
            false,
        ),
        (
            "list",
            "database/sql",
            "[]*store.DB",
            "observe(handle, value)",
            false,
        ),
        (
            "staged",
            "github.com/jmoiron/sqlx",
            "*store.Stmt",
            "handle.Query(value)",
            false,
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, pkg, ty, call, found) in cases {
        let file = format!("{name}.go");
        let source = format!(
            "package catalog\nimport store \"{pkg}\"\nimport \"net/http\"\nfunc {name}(r *http.Request, handle {ty}) {{\nvalue := r.FormValue(\"query\")\n{call}\n}}"
        );
        std::fs::write(dir.path().join(&file), source).unwrap();
        if found {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}
