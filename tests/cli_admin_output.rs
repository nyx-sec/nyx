#![cfg(unix)]

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::fs;
use std::path::Path;

fn nyx(home: &Path) -> Command {
    let mut command = cargo_bin_cmd!("nyx");
    command
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env_remove("RUST_LOG");
    command
}

#[test]
fn config_show_highlights_sections_in_a_color_capture_and_keeps_plain_toml_in_a_pipe() {
    let home = tempfile::tempdir().unwrap();
    let assert = nyx(home.path())
        .args(["config", "path"])
        .assert()
        .success()
        .stderr("");
    let path = std::str::from_utf8(&assert.get_output().stdout).unwrap();
    let config_dir = Path::new(path.strip_suffix('\n').unwrap());
    assert!(config_dir.is_dir());
    fs::write(config_dir.join("nyx.local"), "[output]\nquiet = true\n").unwrap();

    for args in [&["config", "show"][..], &["config", "show", "--all"][..]] {
        let plain = nyx(home.path())
            .args(args)
            .env_remove("NO_COLOR")
            .env("CLICOLOR_FORCE", "0")
            .assert()
            .success()
            .stderr("");
        let stdout = std::str::from_utf8(&plain.get_output().stdout).unwrap();
        let config: toml::Value = toml::from_str(stdout).unwrap();
        assert_eq!(config["output"]["quiet"].as_bool(), Some(true));

        let colored = nyx(home.path())
            .args(args)
            .env_remove("NO_COLOR")
            .env("CLICOLOR_FORCE", "1")
            .assert()
            .success()
            .stderr("");
        let colored = std::str::from_utf8(&colored.get_output().stdout).unwrap();
        assert!(
            colored.contains("\x1b[36m\x1b[1m[output]\x1b[0m"),
            "{colored:?}"
        );
        assert_eq!(console::strip_ansi_codes(colored), stdout);
    }
}

#[test]
fn engine_explanation_distinguishes_on_and_off_with_color_and_text() {
    let home = tempfile::tempdir().unwrap();
    let args = ["scan", "--engine-profile", "fast", "--explain-engine"];
    let colored = nyx(home.path())
        .args(args)
        .env_remove("NO_COLOR")
        .env("CLICOLOR_FORCE", "1")
        .assert()
        .success()
        .stderr("");
    let colored = std::str::from_utf8(&colored.get_output().stdout).unwrap();
    assert!(
        colored
            .lines()
            .any(|l| l.contains("AST patterns:") && l.contains("\x1b[32mon \x1b[0m"))
    );
    assert!(
        colored
            .lines()
            .any(|l| l.contains("Backwards taint:") && l.contains("\x1b[31moff\x1b[0m"))
    );

    nyx(home.path())
        .args(args)
        .env("NO_COLOR", "1")
        .env("CLICOLOR_FORCE", "0")
        .assert()
        .success()
        .stdout(console::strip_ansi_codes(colored).into_owned())
        .stderr("");
}

#[test]
fn index_status_distinguishes_an_unindexed_project_from_an_invalid_path() {
    let home = tempfile::tempdir().unwrap();
    let project = home.path().join("unindexed-project");
    fs::create_dir(&project).unwrap();
    nyx(home.path())
        .args(["index", "status"])
        .arg(&project)
        .assert()
        .success()
        .stdout(predicate::str::contains("Not indexed"))
        .stderr("");

    let missing = home.path().join("nonexistent-project");
    nyx(home.path())
        .args(["index", "status"])
        .arg(missing)
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("nonexistent-project"));
}

#[test]
fn config_error_names_the_invalid_setting_without_rust_debug_output() {
    let home = tempfile::tempdir().unwrap();
    let output = nyx(home.path()).args(["config", "path"]).output().unwrap();
    assert!(output.status.success());
    let path = std::str::from_utf8(&output.stdout).unwrap();
    let config_dir = Path::new(path.trim_end());
    fs::write(config_dir.join("nyx.local"), "[server]\nport = 0\n").unwrap();

    nyx(home.path())
        .args(["config", "show"])
        .env("NO_COLOR", "1")
        .env("CLICOLOR_FORCE", "0")
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::starts_with(
            "error: config validation failed:\n  - [server.port] ",
        ));
}

#[cfg(feature = "dynamic")]
#[test]
fn feedback_reports_success_only_after_saving_the_record() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("logs/feedback.jsonl");
    let args = ["verify-feedback", "1234567890abcdef", "--right", "--upload"];

    nyx(home.path())
        .args(args)
        .env("NYX_TELEMETRY_PATH", &log)
        .assert()
        .success()
        .stdout("")
        .stderr(predicate::str::contains(
            "Feedback saved for 1234567890abcdef",
        ))
        .stderr(predicate::str::contains("Upload is unavailable"));
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(log).unwrap()).unwrap();
    assert_eq!(record["feedback"], "right");

    nyx(home.path())
        .args(args)
        .env("NYX_TELEMETRY_PATH", home.path())
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("could not save feedback"))
        .stderr(predicate::str::contains("Feedback saved").not());
}
