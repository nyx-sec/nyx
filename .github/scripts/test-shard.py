"""Build and run one shard of the workspace's default Cargo test targets."""

import argparse
import hashlib
import json
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", type=int)
    parser.add_argument("total", type=int)
    args = parser.parse_args()
    if not 1 <= args.shard <= args.total:
        parser.error("shard must be between 1 and total")

    metadata_command = ["cargo", "metadata", "--format-version", "1", "--no-deps", "--all-features"]
    metadata = json.loads(subprocess.check_output(metadata_command))
    ran_tests = False
    result = 0
    for package in metadata["packages"]:
        if package["id"] not in metadata["workspace_default_members"]:
            continue
        selectors = []
        for target in package["targets"]:
            if not target["test"]:
                continue
            name = target["name"]
            kind = target["kind"][0]
            # Cargo's --lib selector also covers proc-macro and other library types.
            if kind in {"rlib", "dylib", "staticlib", "cdylib", "proc-macro"}:
                kind = "lib"
            key = hashlib.sha256(f"{kind}:{name}".encode()).digest()
            if int.from_bytes(key, "big") % args.total + 1 != args.shard:
                continue
            selectors.append(f"--{kind}")
            if kind != "lib":
                selectors.append(name)
        if selectors:
            command = [
                "cargo", "nextest", "run", "--all-features", "--no-fail-fast",
                "--package", package["name"], *selectors,
            ]
            print(" ".join(command), flush=True)
            ran_tests = True
            status = subprocess.run(command).returncode
            if status:
                result = status
    if not ran_tests:
        sys.exit(f"Shard {args.shard}/{args.total} has no test targets")
    return result


if __name__ == "__main__":
    sys.exit(main())
