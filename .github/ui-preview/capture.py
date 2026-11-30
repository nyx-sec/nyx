"""Record a static preview from the PR's loopback server and public test fixtures."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests/fixtures/realistic"
ORIGIN = "http://127.0.0.1:19754"


def api(path, params=None, body=None, token=None):
    url = ORIGIN + "/api/" + path
    if params:
        url += "?" + urlencode(params)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Nyx-CSRF"] = token
    data = None if body is None else json.dumps(body).encode()
    with urlopen(Request(url, data=data, headers=headers), timeout=30) as response:
        result = response.read()
        return json.loads(result) if result else None


def scan(token):
    job = api("scans", body={"verify": False}, token=token)
    for _ in range(240):
        current = api("scans/" + job["job_id"])
        if current["status"] == "completed":
            return job["job_id"]
        if current["status"] == "failed":
            raise RuntimeError(current.get("error", "Scan failed"))
        time.sleep(0.25)
    raise TimeoutError("Sample scan did not complete")


def capture(project, output):
    token = api("session")["csrf_token"]
    network = project / "network"
    network.mkdir()
    for src in (FIXTURES.parent / "cross_file_ts_ssrf").glob("*.ts"):
        shutil.copyfile(src, network / src.name)
    reports = project / "reports.py"
    shutil.copyfile(FIXTURES / "path_traversal/path_traversal.py", reports)
    previous = scan(token)
    shutil.copyfile(FIXTURES / "path_traversal/path_traversal_safe.py", reports)
    shutil.copyfile(FIXTURES / "fs_promises/path_traversal_fs_promises_require.ts", project / "storage.ts")
    current = scan(token)

    record_scans(project, output, previous, current, token)


def record_scans(project, output, previous, current, token):
    routes = {}

    def record(endpoint, **query):
        key = "/" + endpoint + ("?" + urlencode(sorted(query.items())) if query else "")
        routes[key] = api(endpoint, query)
        return routes[key]

    rows = api("findings")["findings"]
    assert rows, "The reviewed fixture must contain clickable findings"
    api("triage", body={"fingerprints": [rows[-1]["fingerprint"]],
                        "state": "investigating", "note": "Review the file boundary."}, token=token)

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
    for run in (previous, current):
        record("scans/" + run)
        findings = record(f"scans/{run}/findings")["findings"]
        for row in findings:
            record(f"targets/{target}/scans/{run}/findings/{row['index']}")
        record(f"scans/{run}/logs")
        record(f"scans/{run}/metrics")
    record("scans/compare", left=previous, right=current)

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
            record("explorer/symbols", path=path)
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
    output.write_text(data.replace(str(project), "/sample/ledger-service"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--browser-check", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="nyx-ui-") as directory:
        tmp = Path(directory)
        config = tmp / "config/nyx"
        config.mkdir(parents=True)
        (config / "nyx.local").write_text("[runs]\npersist=true\n[scanner]\nverify=false\n")
        project = tmp / "ledger-service"
        project.mkdir()
        env = dict(os.environ, XDG_CONFIG_HOME=str(tmp / "config"), XDG_DATA_HOME=str(tmp / "data"))
        with subprocess.Popen([str(args.binary.resolve()), "serve", str(project), "--no-browser",
                               "--port", "19754"], env=env) as process:
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError("Preview server exited")
                    try:
                        api("health")
                        break
                    except URLError:
                        time.sleep(0.2)
                capture(project, args.output)
                if args.browser_check:
                    subprocess.run(["node", str(Path(__file__).with_name("smoke.cjs")),
                                    str(args.output), ORIGIN], check=True)
            finally:
                process.terminate()


if __name__ == "__main__":
    main()
