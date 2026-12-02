#!/usr/bin/env python3
"""Compare static scanner reports against the upstream OWASP Java labels."""

import argparse
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

SOURCE = Path("src/main/java")
CASES = SOURCE / "org/owasp/benchmark/testcode"
LABELS = "expectedresults-1.2beta.csv"
LABELS_SHA256 = "ae8e9386b13ec0164500f1a6fa3d0fa981495911a0f29e88a611e9a9df1b4567"
OWASP = ("https://github.com/OWASP-Benchmark/BenchmarkJava", "2734ae486356765ea4e45393a28e20bcb5047f8c")
RULES = ("https://github.com/semgrep/semgrep-rules", "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2")
NYX_RELEASE = "https://github.com/nyx-sec/nyx/releases/tag/v0.9.0"
NYX_SOURCE = "9514f7a5f5024d55e69108b9e133c09c6d22c571"
NYX_MAC_ARM64_SHA256 = "632756f9d74e8e97cb8615e2c4b73fbe9857053ba24d878c6637bbb24a8f9579"
SEMGREP_VERSION = "1.169.0"
SEMGREP_WHEEL = "https://pypi.org/project/semgrep/1.169.0/"
SEMGREP_MAC_ARM64_CORE_SHA256 = "13c2868477c6e8fe92673e43d3f20eeddf96c2a844721d8e44633c5f3ade922b"
NYX_CWES = {22, 78, 79, 89, 90, 327, 328, 330, 643}
OWASP_CWES = NYX_CWES | {501, 614}
NYX_RULE_CWES = {
    "java.cmdi.runtime_exec": 78,
    "java.crypto.insecure_random": 330,
    "java.crypto.math_random": 330,
    "java.sqli.execute_concat": 89,
    "taint-ldap-injection": 90,
    "taint-path-traversal": 22,
    "taint-sql-injection": 89,
    "taint-xpath-injection": 643,
}
NYX_SINK_CWES = {1: 79, 2: 78, 5: 22, 7: 89, 14: 90, 15: 643}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


def checkout_files(repo, upstream, prefix):
    if git(repo, "rev-parse", "HEAD").decode().strip() != upstream[1]:
        raise ValueError(f"{repo} must be checked out at {upstream[1]}")
    if git(repo, "status", "--porcelain", "--untracked-files=no"):
        raise ValueError(f"{repo} has modified tracked files")
    return [Path(name) for name in git(repo, "ls-tree", "-rz", "--name-only", "HEAD", "--", prefix)
            .decode().split("\0") if name]


def read_labels(repo):
    path = repo / LABELS
    if digest(path) != LABELS_SHA256:
        raise ValueError(f"Unexpected checksum for {path}")
    cases = {}
    with path.open(newline="", encoding="utf-8") as source:
        for test, category, positive, cwe, *_ in csv.reader(source):
            if test.startswith("#"):
                continue
            case_path = (CASES / f"{test}.java").as_posix()
            if case_path in cases or positive not in {"true", "false"} or int(cwe) not in OWASP_CWES:
                raise ValueError(f"Invalid or duplicate label for {test}")
            cases[case_path] = {"category": category, "cwe": int(cwe), "positive": positive == "true"}
    if len(cases) != 2740:
        raise ValueError(f"Expected 2,740 unique cases, found {len(cases)}")
    return cases


def stage_java(repo, stage, cases):
    files = {}
    for relative in sorted(checkout_files(repo, OWASP, SOURCE)):
        if relative.suffix != ".java":
            continue
        source = repo / relative
        if not source.is_file() or source.is_symlink():
            raise ValueError(f"Expected a regular Java source file at {source}")
        target = stage / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        files[relative.as_posix()] = digest(target)
    if len(files) != 2793 or cases.keys() - files.keys():
        raise ValueError("Staged Java files differ from the pinned OWASP workload")
    return files


def prepare_rules(repo, path):
    # Semgrep installs this YAML parser in its CLI environment.
    from ruamel.yaml import YAML

    parser = YAML(typ="safe")
    selected = []
    inventory = {}
    for relative in sorted(checkout_files(repo, RULES, "java")):
        if relative.suffix not in {".yml", ".yaml"}:
            continue
        document = parser.load((repo / relative).read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            continue
        for rule in document.get("rules", []):
            cwes = {int(number) for number in re.findall(
                r"\bCWE-(\d+)\b", str(rule.get("metadata", {}).get("cwe", []))
            )} & OWASP_CWES
            if "java" not in rule.get("languages", []) or not cwes:
                continue
            rule_id = ".".join((*relative.parent.parts, rule["id"]))
            if rule_id in inventory:
                raise ValueError(f"Duplicate config rule ID {rule_id}")
            inventory[rule_id] = {"path": relative.as_posix(), "cwes": sorted(cwes)}
            selected.append(dict(rule, id=rule_id))
    if not selected:
        raise ValueError("The pinned Semgrep rules yielded no Java configuration")
    write_json(path, {"rules": selected})
    return inventory


def scanner_env(state, jobs):
    overrides = {
        "HOME": str(state),
        "XDG_CONFIG_HOME": str(state / "config"),
        "XDG_CACHE_HOME": str(state / "cache"),
        "XDG_DATA_HOME": str(state / "data"),
        "SEMGREP_SETTINGS_FILE": str(state / "semgrep.yml"),
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "RAYON_NUM_THREADS": str(jobs),
        "RUST_LOG": "warn,nyx_scanner::commands::scan=info",
        "NO_COLOR": "1",
    }
    certs = Path("/etc/ssl/cert.pem")
    if certs.is_file():
        overrides["SSL_CERT_FILE"] = str(certs)
    state.mkdir()
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(("NYX_", "SEMGREP_", "XDG_"))}
    return env | overrides, overrides


def scan(name, argv, stage, env, output, metadata):
    log = output / f"{name}.stderr"
    start = time.perf_counter()
    with (output / f"{name}.json").open("w") as stdout, log.open("w") as stderr:
        process = subprocess.run(argv, cwd=stage, env=env, stdout=stdout, stderr=stderr)
    metadata["scans"][name] = {
        "argv": [str(arg) for arg in argv],
        "cwd": str(stage),
        "exit_code": process.returncode,
        "wall_seconds": time.perf_counter() - start,
    }
    write_json(output / "metadata.json", metadata)
    if process.returncode:
        raise ValueError(f"{name} exited {process.returncode}; see {log}")


def relative_path(value, stage):
    path = Path(value)
    return (path.relative_to(stage) if path.is_absolute() else path).as_posix()


def nyx_cwes(finding, source_path):
    rule = finding["id"].split(" ", 1)[0]
    if rule in NYX_RULE_CWES:
        return {NYX_RULE_CWES[rule]}
    if rule == "java.crypto.weak_algorithm":
        # This ID names two categories. Inspect the algorithm at the diagnostic span.
        line, column = finding["line"] - 1, finding["col"] - 1
        lines = source_path.read_bytes().splitlines()
        text = b"\n".join([lines[line][column:], *lines[line + 1:]])
        match = re.match(rb'getInstance\s*\(\s*"([^"\n]+)"', text)
        if match and re.match(rb"des/|rc2|rc4|blowfish", match[1], re.IGNORECASE):
            return {327}
        if match and re.fullmatch(rb"md2|md4|md5|sha1|sha-1", match[1], re.IGNORECASE):
            return {328}
    if rule in {"cfg-unguarded-sink", "taint-unsanitised-flow"}:
        caps = (finding.get("evidence") or {}).get("sink_caps", 0)
        return {cwe for bit, cwe in NYX_SINK_CWES.items() if caps & (1 << bit)}
    return set()


def validate_coverage(nyx_log, semgrep, stage, targets):
    counts = re.findall(r"file walk complete, file_count: (\d+)", nyx_log)
    if counts != [str(len(targets))]:
        raise ValueError(f"Nyx file walk counts {counts} did not match {len(targets)} staged sources")
    scanned = {relative_path(path, stage) for path in semgrep["paths"]["scanned"]}
    if scanned != set(targets):
        raise ValueError(f"Semgrep path mismatch: {len(targets.keys() - scanned)} missing, "
                         f"{len(scanned - targets.keys())} unexpected")
    if semgrep["errors"] or semgrep["skipped_rules"]:
        raise ValueError("Semgrep reported scan errors or skipped rules")


def metrics(cases, matches):
    counts = Counter((case["positive"], bool(matches.get(path))) for path, case in cases)
    tp = counts[True, True]
    fp = counts[False, True]
    fn = counts[True, False]
    tn = counts[False, False]
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None}


def score(output, stage, targets, labels, inventory):
    nyx = json.loads((output / "nyx.json").read_text(encoding="utf-8"))
    semgrep = json.loads((output / "semgrep.json").read_text(encoding="utf-8"))
    validate_coverage((output / "nyx.stderr").read_text(encoding="utf-8"), semgrep, stage, targets)
    matches = {"nyx": defaultdict(set), "semgrep": defaultdict(set)}
    excluded = {"nyx": Counter(), "semgrep": Counter()}
    for name, findings, rule_key in (("nyx", nyx["findings"], "id"),
                                     ("semgrep", semgrep["results"], "check_id")):
        for finding in findings:
            path = relative_path(finding["path"], stage)
            rule = finding[rule_key].split(" ", 1)[0]
            if path not in targets:
                raise ValueError(f"{name} reported a path outside the target manifest: {path}")
            if path not in labels:
                excluded[name]["unlabeled_file"] += 1
                continue
            cwes = nyx_cwes(finding, stage / path) if name == "nyx" else inventory[rule]["cwes"]
            if labels[path]["cwe"] in cwes:
                matches[name][path].add(rule)
            else:
                excluded[name]["different_cwe" if cwes else "unmapped_rule"] += 1

    def summarize(scope):
        return {"cases": len(scope), **{name: metrics(scope, matched) for name, matched in matches.items()}}

    semgrep_cwes = {cwe for rule in inventory.values() for cwe in rule["cwes"]}
    shared_cwes = NYX_CWES & semgrep_cwes
    rows = {}
    for cwe in sorted(OWASP_CWES):
        scope = [(path, case) for path, case in labels.items() if case["cwe"] == cwe]
        rows[cwe] = {
            "category": scope[0][1]["category"],
            "mapped": {"nyx": cwe in NYX_CWES, "semgrep": cwe in semgrep_cwes},
            **summarize(scope),
        }
    write_json(output / "cases.json", {
        path: case | {name: sorted(matched.get(path, ())) for name, matched in matches.items()}
        for path, case in labels.items()
    })
    write_json(output / "summary.json", {
        "all_categories": summarize(list(labels.items())),
        "shared_categories": summarize([(path, case) for path, case in labels.items() if case["cwe"] in shared_cwes]),
        "by_cwe": rows,
        "coverage": {"nyx_file_walk_count": len(targets), "semgrep_scanned_paths": len(targets)},
        "raw_findings": {"nyx": len(nyx["findings"]), "semgrep": len(semgrep["results"])},
        "unscored_findings": excluded,
    })


def run(args):
    output = args.output.resolve()
    if args.jobs < 1:
        raise ValueError("--jobs must be at least 1")
    nyx, semgrep = args.nyx.absolute(), args.semgrep.absolute()
    if digest(nyx) != NYX_MAC_ARM64_SHA256:
        raise ValueError("Expected the published Nyx 0.9.0 macOS ARM64 executable")
    if semgrep.parent != Path(sys.executable).absolute().parent:
        raise ValueError("Use the Python and Semgrep executables from the same installation")
    distribution = importlib.metadata.distribution("semgrep")
    core = distribution.locate_file("semgrep/bin/semgrep-core")
    if distribution.version != SEMGREP_VERSION or digest(core) != SEMGREP_MAC_ARM64_CORE_SHA256:
        raise ValueError("Expected Semgrep Community Edition 1.169.0 from the macOS ARM64 wheel")
    output.mkdir(parents=True)
    labels = read_labels(args.owasp)
    config = output / "semgrep-config.json"
    inventory = prepare_rules(args.semgrep_rules, config)
    write_json(output / "semgrep-rules.json", inventory)
    with tempfile.TemporaryDirectory(prefix="nyx-owasp-") as workdir:
        workspace = Path(workdir).resolve()
        stage = workspace / "source"
        targets = stage_java(args.owasp, stage, labels)
        write_json(output / "targets.json", targets)
        env, overrides = scanner_env(workspace / "scanner-home", args.jobs)
        nyx_version = subprocess.check_output([nyx, "--version"], cwd=stage, env=env).decode().strip()
        semgrep_version = subprocess.check_output([semgrep, "--version"], cwd=stage, env=env).decode().strip()
        if nyx_version != "nyx 0.9.0" or semgrep_version != SEMGREP_VERSION:
            raise ValueError(f"Unexpected tool versions: {nyx_version!r} and {semgrep_version!r}")
        hardware = {"machine": platform.machine(), "os": platform.platform(),
                    "cpu_count": os.cpu_count(), "python": platform.python_version()}
        if platform.system() == "Darwin":
            profiler = subprocess.run(["/usr/sbin/system_profiler", "SPHardwareDataType", "-detailLevel", "mini"],
                                      capture_output=True, text=True)
            for line in profiler.stdout.splitlines():
                key, _, value = line.strip().partition(": ")
                if key in {"Model Identifier", "Chip", "Memory"}:
                    hardware[key] = value
        metadata = {
            "schema_version": 1,
            "machine": hardware,
            "owasp": {"source": OWASP[0], "commit": OWASP[1], "labels_sha256": LABELS_SHA256},
            "nyx": {"version": nyx_version, "release": NYX_RELEASE, "source_commit": NYX_SOURCE,
                    "binary_sha256": NYX_MAC_ARM64_SHA256},
            "semgrep": {"version": semgrep_version, "release": SEMGREP_WHEEL, "rules_repo": RULES[0],
                        "core_sha256": SEMGREP_MAC_ARM64_CORE_SHA256, "rules_commit": RULES[1],
                        "rule_count": len(inventory), "config_sha256": digest(config),
                        "python_environment": {item.metadata["Name"]: item.version
                                               for item in importlib.metadata.distributions()}},
            "inputs_sha256": {"target_manifest": digest(output / "targets.json"),
                              "runner": digest(Path(__file__).resolve())},
            "environment_overrides": overrides,
            "scans": {},
        }
        scan("nyx", [nyx, "scan", "--format", "json", "--index", "off", "--no-verify", "--all", SOURCE],
             stage, env, output, metadata)
        scan("semgrep", [semgrep, "scan", "--oss-only", "--json", "--metrics=off", "--disable-version-check",
                         "--no-git-ignore", "--no-rewrite-rule-ids", "--jobs", str(args.jobs),
                         "--config", config, SOURCE], stage, env, output, metadata)
        score(output, stage, targets, labels, inventory)
    write_json(output / "sha256.json", {path.name: digest(path) for path in sorted(output.iterdir())})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("owasp", "nyx", "semgrep", "semgrep-rules", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    try:
        run(args)
    except (OSError, ValueError, ImportError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
