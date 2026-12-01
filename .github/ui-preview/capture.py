"""Record a static preview or run a capture command against a seeded local server."""
import argparse
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from functools import partial
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests/fixtures/realistic"
LOOPBACK = build_opener(ProxyHandler({}))


def request(origin, path, params=None, body=None, token=None):
    url = origin + "/api/" + path
    if params:
        url += "?" + urlencode(params)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Nyx-CSRF"] = token
    data = None if body is None else json.dumps(body).encode()
    with LOOPBACK.open(Request(url, data=data, headers=headers), timeout=30) as response:
        result = response.read()
        return json.loads(result) if result else None


def scan(api, token):
    job = api("scans", body={"verify": False}, token=token)
    for _ in range(240):
        current = api("scans/" + job["job_id"])
        if current["status"] == "completed":
            return job["job_id"]
        if current["status"] == "failed":
            raise RuntimeError(current.get("error", "Scan failed"))
        time.sleep(0.25)
    raise TimeoutError("Sample scan did not complete")


def copy_typescript(source, destination, marketing):
    if not marketing:
        shutil.copyfile(source, destination)
        return
    # These three fixture files annotate the source lines for scanner regression tests.
    text = re.sub(r"(?ms)^/\*\*\n.*?^ \*/\n", "", source.read_text())
    text = re.sub(r"(?m)^//[^\n]*\n|[ \t]+// (?:taint |SSRF sink:)[^\n]*", "", text)
    destination.write_text(text)


def seed_scans(api, project, marketing):
    token = api("session")["csrf_token"]
    network = project / "network"
    network.mkdir()
    for src in (FIXTURES.parent / "cross_file_ts_ssrf").glob("*.ts"):
        copy_typescript(src, network / src.name, marketing)
    if marketing:
        sources = FIXTURES.parent / "real_world"
        shutil.copyfile(sources / "go/state/double_close.go", project / "file_events.go")
        shutil.copyfile(sources / "c/cfg/resource_leak_branches.c", project / "file_reader.c")
    (project / "labels.py").write_text(
        'def format_label(first, last):\n    return first + " " + last\n'
    )
    reports = project / "reports.py"
    shutil.copyfile(FIXTURES / "path_traversal/path_traversal.py", reports)
    storage_fixture = FIXTURES / "fs_promises/path_traversal_fs_promises_require.ts"
    storage = project / "storage.ts"
    copy_typescript(storage_fixture, storage, marketing)
    first = scan(api, token)
    storage.unlink()
    previous = scan(api, token)
    # A local rename changes a saved trace excerpt while preserving the matching
    # finding and the program's output. These files are only scanned statically.
    router = network / "router.ts"
    router.write_text(
        router.read_text()
        .replace("const data = await", "const reply = await")
        .replace("res.json({ data });", "res.json({ data: reply });")
    )
    shutil.copyfile(FIXTURES / "path_traversal/path_traversal_safe.py", reports)
    copy_typescript(storage_fixture, storage, marketing)
    current = scan(api, token)

    rows = api("findings")["findings"]
    if not rows:
        raise RuntimeError("The reviewed fixture must contain clickable findings")
    decision = rows[-1]
    note = "Review the file boundary."
    if marketing:
        decision = next((row for row in rows if row["rule_id"] == "state-double-close"
                         and Path(row["path"]).name == "file_events.go"), None)
        if decision is None:
            raise RuntimeError("The file_events.go fixture is missing its double-close finding")
        note = "Check which caller owns the file handle."
    api("triage", body={"fingerprints": [decision["fingerprint"]],
                        "state": "investigating", "note": note}, token=token)
    return [first, previous, current]


def record_scans(api, project, output, runs):
    routes = {}

    def record(endpoint, **query):
        key = "/" + endpoint + ("?" + urlencode(sorted(query.items())) if query else "")
        routes[key] = api(endpoint, query)
        return routes[key]

    rows = api("findings")["findings"]

    for path in ("overview", "overview/trends", "health", "targets", "findings", "findings/filters",
                 "scans", "triage", "triage/audit", "triage/suppress", "triage/sync-status",
                 "surface", "rules", "config", "config/raw", "config/profiles", "config/sources",
                 "config/sinks", "config/sanitizers", "config/terminators", "debug/summaries"):
        record(path)
    # A preview never needs a real API credential.
    routes["/health"].pop("csrf_token", None)
    routes["/session"] = {"csrf_token": "sample"}
    record("debug/call-graph", scope="project")
    target = next(t["id"] for t in routes["/targets"] if t["active"])

    for rule in routes["/rules"]:
        record("rules/" + rule["id"])
    for row in rows:
        record("findings/" + str(row["index"]))
    for run in runs:
        record("scans/" + run)
        findings = record(f"scans/{run}/findings")["findings"]
        for row in findings:
            detail = f"targets/{target}/scans/{run}/findings/{row['index']}"
            record(detail)
            record(detail + "/history")
        record(f"scans/{run}/logs")
        record(f"scans/{run}/metrics")
    for left in runs:
        for right in runs:
            if left != right:
                record("scans/compare", left=left, right=right)

    record("explorer/hotspots")

    def walk(directory=""):
        entries = record("explorer/tree", **({"path": directory} if directory else {}))
        for entry in entries:
            path = entry["path"]
            if Path(path).name.startswith("."):
                continue
            if entry["entry_type"] == "dir":
                walk(path)
                continue
            record("files", path=path)
            symbols = record("explorer/symbols", path=path)
            for symbol in symbols:
                if symbol.get("summary_id") is not None:
                    record("explorer/return-inputs", path=path, summary_id=symbol["summary_id"])
            record("explorer/findings", path=path)
            if Path(path).suffix not in {".ts", ".py"}:
                continue
            functions = record("debug/functions", file=path)
            record("debug/summaries", file=path)
            record("debug/auth", file=path)
            for fn in functions:
                for view in ("cfg", "ssa", "taint", "abstract-interp", "symex", "pointer", "type-facts"):
                    try:
                        record("debug/" + view, file=path, function=fn["name"])
                    except HTTPError as err:
                        if err.code not in (400, 404, 422):
                            raise
    walk()
    # Keep generated paths stable and independent of the runner.
    data = json.dumps(routes, ensure_ascii=False, separators=(",", ":"))
    for root in sorted({str(project.parent), str(project.parent.resolve())}, key=len, reverse=True):
        data = data.replace(root + "/", "/sample/")
    output.write_text(data)


def saved_trace_pair(api, database, runs):
    _, previous, current = runs
    if [row["id"] for row in api("scans")] != runs[::-1]:
        raise RuntimeError("The capture requires its three completed fixture scans in order")
    # Job completion is visible before the final database transaction commits.
    # Read the stored versions to check what the history and comparison UI can reopen.
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        for _ in range(40):
            rows = db.execute(
                "SELECT id, finding_count, findings_json FROM scans "
                "WHERE id IN (?, ?) AND status = 'completed' AND findings_json IS NOT NULL",
                (previous, current),
            ).fetchall()
            if len(rows) == 2:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Previous and current scan snapshots were not persisted")
    saved = {}
    for scan_id, count, payload in rows:
        saved[scan_id] = json.loads(payload)
        if not count or len(saved[scan_id]) != count:
            raise RuntimeError(f"Incomplete saved findings for scan {scan_id}")

    def has_snippet(finding, text):
        return any(text in (step.get("snippet") or "") for step in finding["evidence"]["flow_steps"])

    comparison = api("scans/compare", {"left": previous, "right": current})
    for row in comparison["changed_findings"]:
        if not row.get("trace_changed"):
            continue
        before = saved[previous][row["trace_baseline_index"]]
        after = saved[current][row["index"]]
        if has_snippet(before, "const data =") and has_snippet(after, "const reply ="):
            return row["fingerprint"]
    raise RuntimeError("The saved comparison is missing the fixture's edited trace")


def capture_database(api, process, project):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("Preview server exited")
        try:
            if api("health")["scan_root"] != str(project):
                raise RuntimeError("Loopback server belongs to a different project")
            break
        except URLError:
            time.sleep(0.2)
    else:
        raise TimeoutError("Preview server did not become ready")

    targets = api("targets")
    if len(targets) != 1 or targets[0]["path"] != str(project):
        raise RuntimeError("The capture target registry is not isolated")
    database = Path(targets[0]["db_path"]).resolve()
    if not database.is_relative_to(project.parent):
        raise RuntimeError("The capture database is outside the temporary directory")
    return database


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path, nargs="?", help="write static preview routes to this file")
    parser.add_argument("--browser-check", action="store_true")
    parser.add_argument("--run-command", nargs=argparse.REMAINDER, metavar="COMMAND",
                        help="run the remaining command with NYX_URL and SCAN_ROOT after seeding")
    args = parser.parse_args()
    if args.run_command is None and not args.output:
        parser.error("provide an output path or --run-command COMMAND")
    if args.run_command is not None and (not args.run_command or args.output or args.browser_check):
        parser.error("--run-command needs a command and runs without an output path or --browser-check")
    if os.name != "posix":
        parser.error("isolated Nyx capture requires a Unix or macOS home directory")

    binary = str(args.binary.resolve())
    with tempfile.TemporaryDirectory(prefix="nyx-ui-", dir="/tmp" if sys.platform == "darwin" else None) as directory:
        tmp = Path(directory).resolve()
        capture_home = tmp / "home"
        capture_home.mkdir()
        config = (capture_home / "Library/Application Support/nyx" if sys.platform == "darwin"
                  else tmp / "config/nyx")
        config.mkdir(parents=True)
        (config / "nyx.local").write_text("[runs]\npersist=true\n[scanner]\nverify=false\n")
        project = tmp / "ledger-service"
        project.mkdir()
        env = {key: value for key, value in os.environ.items() if not key.startswith("NYX_")}
        env.update(HOME=str(capture_home), XDG_CONFIG_HOME=str(tmp / "config"),
                   XDG_DATA_HOME=str(tmp / "data"), XDG_CACHE_HOME=str(tmp / "cache"),
                   XDG_STATE_HOME=str(tmp / "state"))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        api = partial(request, origin)
        with subprocess.Popen([binary, "serve", str(project), "--no-browser", "--host", "127.0.0.1",
                               "--port", str(port)], env=env, cwd=tmp) as process:
            try:
                database = capture_database(api, process, project)
                runs = seed_scans(api, project, marketing=bool(args.run_command))
                if args.run_command:
                    fingerprint = saved_trace_pair(api, database, runs)
                    command_env = dict(os.environ, NYX_URL=origin, SCAN_ROOT=str(project), NYX_BIN=binary,
                                       NYX_PREVIOUS_SCAN_ID=runs[1], NYX_CURRENT_SCAN_ID=runs[2],
                                       NYX_TRACE_FINGERPRINT=fingerprint)
                    subprocess.run(args.run_command, env=command_env, check=True)
                else:
                    record_scans(api, project, args.output, runs)
                    if args.browser_check:
                        subprocess.run(["node", str(Path(__file__).with_name("smoke.cjs")),
                                        str(args.output), origin], check=True)
            finally:
                process.terminate()


if __name__ == "__main__":
    main()
