use super::*;

#[test]
fn gated_sink_dangerous_exact() {
    let result = classify_gated_sink(
        "javascript",
        "setAttribute",
        |_| Some("href".to_string()),
        no_kw,
        no_kw_present,
    );
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::HTML_ESCAPE),
            payload_args: [1usize].as_slice(),
            object_destination_fields: &[],
        }]
    );
}

#[test]
fn gated_sink_dangerous_prefix() {
    let result = classify_gated_sink(
        "javascript",
        "setAttribute",
        |_| Some("onclick".to_string()),
        no_kw,
        no_kw_present,
    );
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::HTML_ESCAPE),
            payload_args: [1usize].as_slice(),
            object_destination_fields: &[],
        }]
    );
}

#[test]
fn gated_sink_safe_suppressed() {
    let result = classify_gated_sink(
        "javascript",
        "setAttribute",
        |_| Some("class".to_string()),
        no_kw,
        no_kw_present,
    );
    assert!(result.is_empty());
}

#[test]
fn gated_sink_dynamic_conservative() {
    // Dynamic activation (e.g. `setAttribute(attrVar, val)`) returns the
    // ALL_ARGS_PAYLOAD sentinel so callers expand payload tracking to
    // every positional arg, the activation arg itself is a vulnerability
    // path when attacker-controlled.
    let result = classify_gated_sink("javascript", "setAttribute", |_| None, no_kw, no_kw_present);
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::HTML_ESCAPE),
            payload_args: ALL_ARGS_PAYLOAD,
            object_destination_fields: &[],
        }]
    );
}

#[test]
fn gated_sink_no_match() {
    let result = classify_gated_sink(
        "rust",
        "setAttribute",
        |_| Some("href".to_string()),
        no_kw,
        no_kw_present,
    );
    assert!(result.is_empty());
}

#[test]
fn gated_sink_absent_positional_activation_arg_suppresses() {
    // CVE-2025-48882 (PHPOffice/Math): the fix drops the `LIBXML_DTDLOAD`
    // options arg (`$dom->loadXML($content)`), which is XXE-safe under the
    // libxml >= 2.9 default.  With the options activation arg ABSENT
    // (const_arg None AND arg_present false) the ValueMatch XXE gate must
    // NOT fire, rather than firing conservatively on the dynamic-unknown
    // path.
    let result = classify_gated_sink_with_presence(
        "php",
        "dom.loadXML",
        |_| None, // options arg has no resolvable constant value...
        no_kw,
        no_kw_present,
        |_| false, // ...because it is absent entirely
    );
    assert!(
        result.is_empty(),
        "absent options arg must suppress the XXE gate: {result:?}"
    );

    // Sibling gates on the same shape: bare `simplexml_load_string($xml)`.
    let simplexml = classify_gated_sink_with_presence(
        "php",
        "simplexml_load_string",
        |_| None,
        no_kw,
        no_kw_present,
        |_| false,
    );
    assert!(simplexml.is_empty(), "{simplexml:?}");
}

#[test]
fn gated_sink_present_dynamic_activation_still_fires() {
    // `$dom->loadXML($content, $runtimeFlags)`: the options arg is PRESENT
    // but dynamic.  An attacker-controlled flags value could enable entity
    // expansion, so the gate still fires conservatively (ALL_ARGS_PAYLOAD).
    let result = classify_gated_sink_with_presence(
        "php",
        "dom.loadXML",
        |_| None,
        no_kw,
        no_kw_present,
        |idx| idx <= 1, // arg 1 (options) IS present
    );
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::XXE),
            payload_args: ALL_ARGS_PAYLOAD,
            object_destination_fields: &[],
        }]
    );
}

#[test]
fn gated_sink_present_dangerous_positional_fires_restricted() {
    // `$dom->loadXML($content, LIBXML_DTDLOAD)`: dangerous flag present →
    // fire, payload restricted to arg 0 (the XML string).
    let result = classify_gated_sink_with_presence(
        "php",
        "dom.loadXML",
        |idx| (idx == 1).then(|| "LIBXML_DTDLOAD".to_string()),
        no_kw,
        no_kw_present,
        |idx| idx <= 1,
    );
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::XXE),
            payload_args: [0usize].as_slice(),
            object_destination_fields: &[],
        }]
    );
}

#[test]
fn gated_sink_wrapper_assumes_activation_arg_present() {
    // The 3-arg `classify_gated_sink` wrapper preserves the historical
    // conservative-fire-on-unknown behaviour (arg_present = always true) for
    // name-only callers, so it still fires on an unresolved activation arg.
    let result = classify_gated_sink("php", "dom.loadXML", |_| None, no_kw, no_kw_present);
    assert_eq!(result.len(), 1, "{result:?}");
    assert_eq!(result[0].payload_args, ALL_ARGS_PAYLOAD);
}

#[test]
fn gated_sink_returns_payload_args() {
    // setAttribute: payload is arg 1
    let result = classify_gated_sink(
        "javascript",
        "setAttribute",
        |_| Some("href".to_string()),
        no_kw,
        no_kw_present,
    );
    assert_eq!(result[0].payload_args, &[1]);

    // parseFromString: payload is arg 0
    let result = classify_gated_sink(
        "javascript",
        "parseFromString",
        |idx| {
            if idx == 1 {
                Some("text/html".to_string())
            } else {
                None
            }
        },
        no_kw,
        no_kw_present,
    );
    assert_eq!(result[0].payload_args, &[0]);
}

#[test]
fn gated_sink_parse_from_string_safe_mime() {
    let result = classify_gated_sink(
        "javascript",
        "parseFromString",
        |idx| {
            if idx == 1 {
                Some("text/xml".to_string())
            } else {
                None
            }
        },
        no_kw,
        no_kw_present,
    );
    assert!(result.is_empty());
}

#[test]
fn gated_sink_python_popen_shell_true() {
    let result = classify_gated_sink(
        "python",
        "Popen",
        |_| None,
        |kw| {
            if kw == "shell" {
                Some("True".to_string())
            } else {
                None
            }
        },
        |kw| kw == "shell",
    );
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::SHELL_ESCAPE),
            payload_args: [0usize].as_slice(),
            object_destination_fields: &[],
        }]
    );
}

#[test]
fn gated_sink_python_popen_shell_false() {
    let result = classify_gated_sink(
        "python",
        "Popen",
        |_| None,
        |kw| {
            if kw == "shell" {
                Some("False".to_string())
            } else {
                None
            }
        },
        |kw| kw == "shell",
    );
    assert!(result.is_empty());
}

#[test]
fn code_flag_covers_clusters_wrappers_and_interpreters() {
    assert!(is_code_flag("bash", "-c"));
    assert!(is_code_flag("/bin/sh", "-lc"));
    assert!(is_code_flag("zsh", "-ic"));
    assert!(!is_code_flag("bash", "-x"));
    assert!(!is_code_flag("bash", "--norc"));
    assert!(is_code_flag("cmd.exe", "/C"));
    assert!(is_code_flag("python3.11", "-c"));
    assert!(is_code_flag("ruby", "-e"));
    assert!(is_code_flag("node", "--eval"));
    assert!(!is_code_flag("git", "-c"));
    assert!(is_command_runner_program("C:\\Windows\\System32\\CMD.EXE"));
    assert!(is_command_runner_program("env"));
    assert!(is_wrapper_command("/usr/bin/sudo"));
    assert!(!is_command_runner_program("git"));
    assert!(!is_command_runner_program("ls"));
    assert!(is_option_runner_program("/usr/bin/git"));
    assert!(is_option_runner_program("ssh"));
    assert!(is_option_runner_program("find"));
    assert!(is_option_runner_program("/usr/bin/convert"));
    assert!(is_option_runner_program("watch"));
    assert!(is_option_runner_program("ncat"));
    assert!(!is_option_runner_program("ping"));
    assert!(!is_option_runner_program("ls"));
}

#[test]
fn gated_sink_python_popen_no_shell_suppresses() {
    // `Popen(cmd)` without a `shell` keyword is argv form, the same as
    // `subprocess.Popen` and `subprocess.run`: no shell starts, so the gate
    // does not fire.  The inline shell array `Popen(["sh", "-c", x])` is
    // recognised from the call's arguments instead.
    let result = classify_gated_sink("python", "Popen", |_| None, |_| None, no_kw_present);
    assert!(result.is_empty());
}

#[test]
fn gated_sink_python_popen_shell_dynamic_conservative() {
    // `shell=flag` is present but not a literal: cannot be proven safe.
    let result = classify_gated_sink("python", "Popen", |_| None, |_| None, |kw| kw == "shell");
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::SHELL_ESCAPE),
            payload_args: ALL_ARGS_PAYLOAD,
            object_destination_fields: &[],
        }]
    );
}

// ── New multi-kwarg gate path (dangerous_kwargs) tests ─────────────────

/// `subprocess.run(cmd, shell=True)` → activates via multi-kwarg gate.
#[test]
fn gated_sink_subprocess_run_shell_true() {
    let result = classify_gated_sink(
        "python",
        "subprocess.run",
        |_| None,
        |kw| {
            if kw == "shell" {
                Some("True".to_string())
            } else {
                None
            }
        },
        |kw| kw == "shell",
    );
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::SHELL_ESCAPE),
            payload_args: [0usize].as_slice(),
            object_destination_fields: &[],
        }]
    );
}

/// `subprocess.run(cmd, shell=False)` → explicit safe literal suppresses the gate.
#[test]
fn gated_sink_subprocess_run_shell_false() {
    let result = classify_gated_sink(
        "python",
        "subprocess.run",
        |_| None,
        |kw| {
            if kw == "shell" {
                Some("False".to_string())
            } else {
                None
            }
        },
        |kw| kw == "shell",
    );
    assert!(result.is_empty());
}

/// `subprocess.run(cmd)` → no shell kwarg → presence-aware gate suppresses.
/// This is the behavioural difference from the legacy `Popen` gate path.
#[test]
fn gated_sink_subprocess_run_shell_absent_suppresses() {
    let result = classify_gated_sink(
        "python",
        "subprocess.run",
        |_| None,
        |_| None,
        no_kw_present,
    );
    assert!(result.is_empty());
}

/// `subprocess.run(cmd, shell=flag)` → shell kwarg present but dynamic →
/// conservative activate. Multi-kwarg dynamic-present branch also returns
/// ALL_ARGS_PAYLOAD so the activation pathway is not narrowed.
#[test]
fn gated_sink_subprocess_run_shell_dynamic_conservative() {
    let result = classify_gated_sink(
        "python",
        "subprocess.run",
        |_| None,
        |_| None, // dynamic: no literal available
        |kw| kw == "shell",
    );
    assert_eq!(
        result.as_slice(),
        &[GateMatch {
            label: DataLabel::Sink(Cap::SHELL_ESCAPE),
            payload_args: ALL_ARGS_PAYLOAD,
            object_destination_fields: &[],
        }]
    );
}

/// Destination-flow gate always fires; returns `object_destination_fields`
/// verbatim for the caller to apply object-literal field filtering.
#[test]
fn gated_sink_destination_positional_always_fires() {
    // `fetch(url)`, arg 0 is the URL (positional destination) OR an
    // object with a `url` field. The gate fires unconditionally, with
    // `url` declared as the object-literal destination-field for the
    // `fetch({url, body})` shape.
    let result = classify_gated_sink(
        "javascript",
        "fetch",
        |_| None, // no literal, Destination mode doesn't inspect it
        no_kw,
        no_kw_present,
    );
    let m = find_match_with_caps(&result, Cap::SSRF).expect("fetch SSRF gate should fire");
    assert_eq!(m.label, DataLabel::Sink(Cap::SSRF));
    assert_eq!(m.payload_args, &[0]);
    assert_eq!(m.object_destination_fields, &["url"]);
}

/// Destination gate with `object_destination_fields` surfaces them for
/// the CFG caller to drive object-literal field filtering.
#[test]
fn gated_sink_destination_object_fields_surfaced() {
    // `http.request(opts, cb)`, opts is an object with destination fields.
    let result = classify_gated_sink("javascript", "http.request", |_| None, no_kw, no_kw_present);
    let m = result
        .first()
        .copied()
        .expect("http.request gate should fire");
    assert_eq!(m.label, DataLabel::Sink(Cap::SSRF));
    assert_eq!(m.payload_args, &[0]);
    assert!(
        m.object_destination_fields
            .iter()
            .any(|&f| f == "host" || f == "hostname"),
        "expected host/hostname in destination fields, got {:?}",
        m.object_destination_fields,
    );
}

/// `fetch` carries both SSRF (URL flow) and `DATA_EXFIL` (body / headers /
/// json flow) gates. Both must fire from a single classify call so the
/// downstream CFG can build per-cap filters.
#[test]
fn gated_sink_fetch_emits_ssrf_and_data_exfil() {
    let result = classify_gated_sink("javascript", "fetch", |_| None, no_kw, no_kw_present);
    let ssrf = find_match_with_caps(&result, Cap::SSRF).expect("SSRF gate fires");
    assert_eq!(ssrf.label, DataLabel::Sink(Cap::SSRF));
    assert_eq!(ssrf.payload_args, &[0]);
    assert_eq!(ssrf.object_destination_fields, &["url"]);

    let exfil = find_match_with_caps(&result, Cap::DATA_EXFIL).expect("DATA_EXFIL gate fires");
    assert_eq!(exfil.label, DataLabel::Sink(Cap::DATA_EXFIL));
    assert_eq!(exfil.payload_args, &[1]);
    assert!(
        exfil.object_destination_fields.contains(&"body"),
        "expected body in DATA_EXFIL destination fields, got {:?}",
        exfil.object_destination_fields,
    );
}
