mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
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
            "stdlib_context_query",
            "database/sql",
            "*store.DB",
            "handle.QueryContext(r.Context(), value)",
            true,
        ),
        (
            "stdlib_context_bound",
            "database/sql",
            "*store.DB",
            "handle.QueryContext(r.Context(), \"SELECT ?\", value)",
            false,
        ),
        (
            "sqlx_rows",
            "github.com/jmoiron/sqlx",
            "*store.DB",
            "handle.QueryxContext(r.Context(), value)",
            true,
        ),
        (
            "sqlx_bound",
            "github.com/jmoiron/sqlx",
            "*store.Tx",
            "handle.QueryRowx(\"SELECT ?\", value)",
            false,
        ),
        (
            "sqlx_query",
            "github.com/jmoiron/sqlx",
            "*store.Tx",
            "handle.QueryRowx(value)",
            true,
        ),
        (
            "sqlx_context_dest",
            "github.com/jmoiron/sqlx",
            "*store.Tx",
            "handle.GetContext(r.Context(), &value, \"SELECT title\")",
            false,
        ),
        (
            "sqlx_context_query",
            "github.com/jmoiron/sqlx",
            "*store.DB",
            "handle.SelectContext(r.Context(), &row, value)",
            true,
        ),
        (
            "sqlx_context_bound",
            "github.com/jmoiron/sqlx",
            "*store.DB",
            "handle.NamedQueryContext(r.Context(), \"SELECT :x\", value)",
            false,
        ),
        (
            "sqlx_prepared",
            "github.com/jmoiron/sqlx",
            "*store.NamedStmt",
            "handle.QueryxContext(r.Context(), value)",
            false,
        ),
        (
            "sqlx_foreign",
            "example.org/other/sqlx",
            "*store.DB",
            "handle.QueryxContext(r.Context(), value)",
            false,
        ),
        (
            "sqlx_real_constructor",
            "github.com/jmoiron/sqlx",
            "any",
            "db, _ := store.Open(\"postgres\", \"config\"); db.QueryxContext(r.Context(), value)",
            true,
        ),
        (
            "sqlx_discarded_handle",
            "github.com/jmoiron/sqlx",
            "any",
            "_, err := store.Open(\"driver\", \"config\"); if other, ok := err.(runner); ok {other.QueryxContext(r.Context(), value)}",
            false,
        ),
        (
            "sqlx_separate_error",
            "github.com/jmoiron/sqlx",
            "any",
            "db, err := store.Open(\"driver\", \"config\"); _ = db; if other, ok := err.(runner); ok {other.QueryxContext(r.Context(), value)}",
            false,
        ),
        (
            "sqlx_prepared_spelling",
            "github.com/jmoiron/sqlx",
            "*store.NamedStmt",
            "SqlxDb := handle; SqlxDb.QueryxContext(r.Context(), value)",
            false,
        ),
        (
            "sqlx_real_spelling",
            "github.com/jmoiron/sqlx",
            "*store.DB",
            "SqlxDb := handle; SqlxDb.QueryxContext(r.Context(), value)",
            true,
        ),
        (
            "sqlx_shadowed_constructor",
            "github.com/jmoiron/sqlx",
            "factory",
            "store := handle; db, _ := store.Open(\"local\", \"config\"); db.QueryxContext(r.Context(), value)",
            false,
        ),
        (
            "sqlx_constructor_lookalike",
            "example.org/other/sqlx",
            "any",
            "sqlx := handle; db, _ := sqlx.Open(\"local\", \"config\"); db.QueryxContext(r.Context(), value)",
            false,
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
            "local_inner",
            "database/sql",
            "*store.DB",
            "var h *store.DB = handle; { var h local; h.Query(value) }",
            false,
        ),
        (
            "outer_after",
            "database/sql",
            "*store.DB",
            "{ handle := local{}; _ = handle }; handle.Query(value)",
            true,
        ),
        (
            "outer_before",
            "database/sql",
            "*store.DB",
            "handle.Query(value); { handle := local{}; _ = handle }",
            true,
        ),
        (
            "copy",
            "database/sql",
            "*store.DB",
            "var h *store.DB = handle; inner := h; inner.Query(value)",
            true,
        ),
        (
            "assigned",
            "database/sql",
            "*store.DB",
            "handle = other(); handle.Exec(value)",
            true,
        ),
        (
            "grouped",
            "database/sql",
            "*store.DB",
            "var (h *store.DB = handle; prepared *store.Stmt); h.Query(value); _ = prepared",
            true,
        ),
        (
            "dest",
            "github.com/jmoiron/sqlx",
            "*store.Tx",
            "handle.Select(&value, \"SELECT title\")",
            false,
        ),
        (
            "statement_chain",
            "database/sql",
            "*store.Tx",
            "handle.Stmt(prepared).Query(value)",
            false,
        ),
        (
            "redeclared",
            "database/sql",
            "*store.DB",
            "handle, err := load(); _ = err; handle.Exec(value)",
            true,
        ),
        (
            "labeled_shadow",
            "database/sql",
            "*store.DB",
            "{ again: var handle local; handle.Query(value); goto again }",
            false,
        ),
        (
            "prepared_row_scan",
            "database/sql",
            "*store.Stmt",
            "db := handle; db.QueryRow(value).Scan(&row)",
            false,
        ),
        (
            "prepared_copy",
            "database/sql",
            "*store.Stmt",
            "var db *store.Stmt = handle; db.ExecContext(r.Context(), value)",
            false,
        ),
        (
            "prepared_nested_source",
            "github.com/jmoiron/sqlx",
            "*store.Stmt",
            "db := handle; db.QueryRow(r.FormValue(\"title\"))",
            false,
        ),
        (
            "prepared_shadow",
            "database/sql",
            "*store.Stmt",
            "var db *store.Stmt = handle; { var db *store.DB; db.Query(value) }",
            true,
        ),
        (
            "prepared_sibling",
            "database/sql",
            "*store.Stmt",
            "var db *store.Stmt = handle; var connection *store.DB; _, _ = db.QueryRow(value), connection.QueryRow(value)",
            true,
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
    for (file, imports, params, found) in [
        (
            "named_statement.go",
            "store \"database/sql\"",
            "db *store.Stmt",
            false,
        ),
        (
            "named_connection.go",
            "store \"database/sql\"",
            "db *store.DB",
            true,
        ),
        (
            "named_unknown.go",
            "store \"database/sql\"",
            "db Runner",
            true,
        ),
        (
            "signature.go",
            "store \"database/sql\"",
            "store *http.Request, handle *store.DB",
            true,
        ),
        (
            "ambiguous.go",
            "store \"database/sql\"; store \"example.org/other\"",
            "handle *store.DB",
            false,
        ),
        (
            "otherfirst.go",
            "store \"example.org/other\"; store \"database/sql\"",
            "handle *store.DB",
            false,
        ),
        (
            "defaultname.go",
            "\"database/sql\"; \"example.org/go-sql\"",
            "handle *sql.DB",
            true,
        ),
    ] {
        let receiver = if file.starts_with("named_") {
            "db"
        } else {
            "handle"
        };
        let source = format!(
            "package catalog\nimport ({imports}; \"net/http\")\nfunc lookup(r *http.Request, {params}) {{\nvalue := r.FormValue(\"query\")\n{receiver}.Query(value)\n}}"
        );
        std::fs::write(dir.path().join(file), source).unwrap();
        if found {
            expected.insert(file.to_owned());
        }
    }
    // The request value is a driver argument. The typed sqlx receiver must
    // not turn its package's DB type name into a generic source-level db selector.
    std::fs::write(
        dir.path().join("wrapped_bound_value.go"),
        r#"package catalog
import ("context"; "net/http"; sx "github.com/jmoiron/sqlx")
type filter struct { values []interface{} }
func lookupBound(r *http.Request, handle *sx.DB) {
    req := filter{values: []interface{}{r.FormValue("id")}}
    query, args := boundQuery(req)
    executeFilter(r.Context(), handle, query, args)
}
func boundQuery(req filter) (string, []interface{}) {
    return "SELECT id FROM records WHERE id = ?", req.values
}
func executeFilter(ctx context.Context, handle *sx.DB, query string, args []interface{}) {
    handle.QueryContext(ctx, handle.Rebind(query), args...)
}"#,
    )
    .unwrap();
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| {
            d.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & Cap::SQL_QUERY.bits() != 0)
        })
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
