"""Build the Cargo test targets for one CI shard and run its assigned cases."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from shared_z3 import cargo_config

# On #134 the two longest cases in this binary each took 10–13 minutes.
LONG_BINARY = "rust_frameworks_corpus"
# These two binaries accounted for over half the summed test time on Linux.
CASE_SHARDED = {"auth_analysis_tests", "state_tests"}
LIB_KINDS = {"lib", "rlib", "dylib", "staticlib", "cdylib", "proc-macro"}


def test_targets(metadata):
    features = {node["id"]: set(node["features"]) for node in metadata["resolve"]["nodes"]}
    for package in metadata["packages"]:
        if package["id"] not in metadata["workspace_default_members"]:
            continue
        for target in package["targets"]:
            required = set(target.get("required-features", []))
            if target["test"] and required <= features[package["id"]]:
                kind = target["kind"][0]
                yield package["name"], "lib" if kind in LIB_KINDS else kind, target["name"]


def run_shard(shard, total, features, shared_z3=None):
    nextest = ["cargo", "nextest"]
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--format-version", "1", *features,
    ]))
    config = cargo_config(shared_z3, metadata) if shared_z3 and features == ["--all-features"] else []
    if config:
        print("Reusing the shared bundled Z3 library.", flush=True)
    targets = list(test_targets(metadata))
    long_target = ("nyx-scanner", "test", LONG_BINARY)
    separate_long = total > 1 and long_target in targets
    workers = total - int(separate_long)
    packages = {}
    for package, kind, name in targets:
        target = (package, kind, name)
        split_cases = package == "nyx-scanner" and kind == "test" and name in CASE_SHARDED
        if separate_long and (target == long_target or shard == total):
            include = target == long_target and shard == total
        elif split_cases:
            include = True
        else:
            key = hashlib.sha256(f"{kind}:{name}".encode()).digest()
            include = int.from_bytes(key, "big") % workers + 1 == shard
        if include:
            packages.setdefault(package, []).append((kind, name, split_cases))

    if not packages:
        raise SystemExit(f"Shard {shard}/{total} has no test targets")

    result = 0
    for package, selected in packages.items():
        selectors = []
        split_names = []
        for kind, name, split_cases in selected:
            selectors.append(f"--{kind}")
            if kind != "lib":
                selectors.append(name)
            if split_cases:
                split_names.append(name)
        build = [*config, *features, "--package", package, *selectors]
        run = [*nextest, "run", "--no-fail-fast"]
        if not split_names or workers == 1:
            status = subprocess.run([*run, *build]).returncode
            result = status or result
            continue

        # Build this subset once. Native hash partitioning assigns each case in
        # the large binaries independently of which other binaries are present.
        with tempfile.TemporaryDirectory() as temp:
            binaries = Path(temp) / "binaries.json"
            with binaries.open("w") as stream:
                subprocess.run([*nextest, "list", *build, "--list-type", "binaries-only",
                                "--message-format", "json"], stdout=stream, check=True)
            run += ["--binaries-metadata", str(binaries)]
            large = " | ".join(f"binary(={name})" for name in split_names)
            status = subprocess.run([*run, "-E", large, "--partition", f"hash:{shard}/{workers}"]).returncode
            result = status or result
            if len(selected) > len(split_names):
                status = subprocess.run([*run, "-E", f"not ({large})"]).returncode
                result = status or result
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", type=int)
    parser.add_argument("total", type=int)
    parser.add_argument("--shared-z3", type=Path, help="directory containing the CI native Z3 build")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--all-features", action="store_true")
    mode.add_argument("--features")
    args = parser.parse_args()
    if not 1 <= args.shard <= args.total:
        parser.error("shard must be between 1 and total")
    raise SystemExit(run_shard(args.shard, args.total,
                               ["--all-features"] if args.all_features else ["--features", args.features],
                               args.shared_z3))
