use std::path::Path;

use nyx_scanner::{
    ast::bench_run_ast_queries,
    labels::Cap,
    scan_no_index,
    utils::config::{AnalysisMode, Config},
};

#[test]
fn java_file_exists_consumes_the_receiver_path() {
    let code = r#"import java.io.File;
import javax.servlet.http.HttpServletRequest;

class Handler {
    boolean check(HttpServletRequest request, boolean enabled) {
        String path = request.getParameter("path");
        java.io.File qualified = new java.io.File("/srv/files/", path);
        if (qualified.exists()) record(); // qualified sink
        var imported = new File(path);
        File copy = imported;
        if (copy.exists()) record(); // imported sink
        if (enabled && copy.exists()) record(); // short-circuit sink
        new File(path).exists(); // inline sink
        new File(path);
        new File("/srv/files/logo.png").exists();
        var lookup = new Lookup(path);
        lookup.exists();
        var unrelatedFile = new app.File(path);
        unrelatedFile.exists();
        return qualified.exists(); // return sink
    }

    void record() {}
}
"#;
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("Handler.java"), code).unwrap();
    let mut cfg = Config::default();
    cfg.scanner.mode = AnalysisMode::Taint;
    let mut actual: Vec<_> = scan_no_index(temp.path(), &cfg)
        .unwrap()
        .into_iter()
        .filter(|diag| {
            diag.evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & Cap::FILE_IO.bits() != 0)
        })
        .map(|diag| diag.line)
        .collect();
    actual.sort_unstable();
    actual.dedup();

    let expected: Vec<_> = code
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with(" sink").then_some(index + 1))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn java_math_random_checks_the_receiver_and_consuming_use() {
    let code = r#"import java.security.SecureRandom;
import javax.servlet.http.HttpSession;

class Handler {
    void remember(HttpSession session) {
        double value = java.lang.Math.random(); // insecure randomness
        String rememberMeKey = Double.toString(value).substring(2);
        session.setAttribute("remember-me", rememberMeKey);
    }

    public double createToken() {
        return Math.random(); // insecure randomness
    }

    public double createSecureToken() {
        return new SecureRandom().nextDouble();
    }

    void sample() {
        if (Math.random() < 0.05) emitMetric();
    }

    public double customToken() {
        return custom.Math.random();
    }

    public double customTokenFromInstance(CustomMath Math) {
        return Math.random();
    }

    static class Shadowed {
        static class Math {
            static double random() { return 0; }
        }
        public double createToken() { return Math.random(); }
    }
}
"#;
    let math_random_lines = |code: &str| {
        let mut lines: Vec<_> = bench_run_ast_queries(
            code.as_bytes(),
            Path::new("src/Handler.java"),
            &Config::default(),
        )
        .into_iter()
        .filter(|diag| diag.id == "java.crypto.math_random")
        .map(|diag| diag.line)
        .collect();
        lines.sort_unstable();
        lines
    };
    let expected: Vec<_> = code
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            line.ends_with("// insecure randomness")
                .then_some(index + 1)
        })
        .collect();
    assert_eq!(math_random_lines(code), expected);
    assert!(
        math_random_lines(
            "import custom.Math; class Handler { public double token() { return Math.random(); } }"
        )
        .is_empty()
    );
}
