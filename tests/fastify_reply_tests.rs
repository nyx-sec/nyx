use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::{AnalysisMode, Config};

const SOURCE: &str = r#"
const server = require('fastify')();

server.get('/object', (request, reply) => {
    const message = request.query.message;
    reply.send({ message });
});

server.get('/array', (request, reply) => {
    const message = request.query.message;
    reply.code(200).send([message]);
});

server.get('/html', (request, reply) => {
    const message = request.query.message;
    reply.type('text/html').send(message); // html
});

server.get('/custom', (request, reply) => {
    const message = request.query.message;
    reply.type('text/html').serializer(result => result.message).send({ message }); // html
});

server.get('/custom-separate', (request, reply) => {
    const message = request.query.message;
    reply.header('Content-Type', 'text/html');
    reply.serializer(result => result.message);
    reply.send({ message }); // html
});
"#;

fn assert_html_findings(extension: &str) {
    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(workspace.path().join(format!("app.{extension}")), SOURCE).unwrap();
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    let diagnostics = nyx_scanner::scan_no_index(workspace.path(), &config).unwrap();

    let mut reported: Vec<_> = diagnostics
        .iter()
        .filter(|finding| {
            finding
                .evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
        .map(|finding| finding.line)
        .collect();
    reported.sort_unstable();
    reported.dedup();

    let expected: Vec<_> = SOURCE
        .lines()
        .enumerate()
        .filter_map(|(line, source)| source.ends_with("// html").then_some(line + 1))
        .collect();
    assert_eq!(reported, expected, "{diagnostics:#?}");
}

#[test]
fn fastify_serializes_default_json_payloads_and_reports_html_responses() {
    assert_html_findings("js");
    assert_html_findings("ts");
}
