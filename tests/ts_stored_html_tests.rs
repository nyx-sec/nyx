mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn express_handlers_share_only_the_written_module_field() {
    let source = r#"import express, { type Request, type Response } from "express";
import escapeHtml from "escape-html";
const app = express();
const profile = { note: "Welcome", title: "Profile" };

app.get("/profile", (_req: Request, res: Response) => {
    res.send("<p>" + profile.note + "</p>"); // unescaped
});
app.get("/title", (_req: Request, res: Response) => {
    res.send("<p>" + profile.title + "</p>");
});
app.get("/escaped", (_req: Request, res: Response) => {
    res.send("<p>" + escapeHtml("" + profile.note) + "</p>");
});
app.post("/profile", (req: Request, res: Response) => {
    profile.note = req.body.note;
    res.sendStatus(204);
});
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("express_record.ts"), source).unwrap();
    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
    let reported: std::collections::BTreeSet<_> = findings
        .iter()
        .filter(|diag| {
            diag.evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
        .map(|diag| diag.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("// unescaped").then_some(i + 1))
        .collect();
    assert_eq!(reported, expected, "{findings:#?}");
}
