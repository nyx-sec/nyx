mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn express_header_contract_applies_to_scalar_native_headers() {
    let source = r#"import type { Request as Incoming, Response as Outgoing } from EXPRESS;
import Database from 'better-sqlite3';
export async function page(req: Incoming, res: Outgoing): Promise<void> {
    REWRITE
    const field = (req.headers[KEY] as string) || '';
    const capture = (value: string) => () => value.trim();
    const read = capture(field);
    const column = read();
    if (!/^(name|created)$/.test(String(column))) return;
    const db = new Database(':memory:');
    db.prepare('SELECT name FROM records ORDER BY ' + column).all();
    res.end();
}
"#;
    for (module, key, rewrite, report) in [
        ("'express'", "'referer'", "", false),
        ("'express'", "'x-order'", "", false),
        ("'express'", "'set-cookie'", "", true),
        ("'express'", "'x-order'", "rewire(req);", true),
        ("'another-framework'", "'x-order'", "", true),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let fixture = source
            .replace("EXPRESS", module)
            .replace("KEY", key)
            .replace("REWRITE", rewrite);
        std::fs::write(directory.path().join("page.ts"), fixture).unwrap();
        let found = scan_fixture_dir(directory.path(), AnalysisMode::Full)
            .into_iter()
            .any(|finding| {
                finding
                    .evidence
                    .is_some_and(|evidence| evidence.sink_caps & Cap::SQL_QUERY.bits() != 0)
            });
        assert_eq!(found, report, "{module} {key} {rewrite}");
    }
}
