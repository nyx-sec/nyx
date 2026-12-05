"""Share Cargo's vendored Z3 static library between native test-profile builds."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


# The locked z3-src 504.1.0 builds native 5.4.1; z3-sys 0.14.2 supports 4.13.3+.
# Accept only the metadata verified for this pair. A new version uses Cargo's
# regular build until its build-script contract has been reviewed.
VERSION_METADATA = {
    "version_major": "5", "version_minor": "4", "version_patch": "1",
    "min_supported_major": "4", "min_supported_minor": "13", "min_supported_patch": "3",
}


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def host():
    return next(line.removeprefix("host: ") for line in output("rustc", "-vV").splitlines()
                if line.startswith("host: "))


def fingerprint():
    # The Rust channel may vary. The native target, C++ toolchain, profile and
    # dependency source must agree. Hash Cargo config contents, including any
    # runner overrides, without storing them in the artifact.
    inputs = [Path(__file__), Path("Cargo.lock"), Path("Cargo.toml")]
    for root in (Path.cwd(), *Path.cwd().parents):
        inputs.extend(root / ".cargo" / name for name in ("config", "config.toml"))
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    inputs.extend(cargo_home / name for name in ("config", "config.toml"))
    data = {
        "files": [hashlib.sha256(path.read_bytes()).hexdigest()
                  for path in dict.fromkeys(inputs) if path.is_file()],
        "target": host(),
        # cc uses the target's CRT mode. Other Rust cfg feature names can
        # differ between channels without changing the C++ compiler flags.
        "static_crt": 'target_feature="crt-static"' in output("rustc", "--print", "cfg").splitlines(),
        "tools": [output(tool, "--version") for tool in ("cc", "c++", "cmake")],
        "env": {k: v for k, v in os.environ.items()
                if k.startswith(("CC", "CXX", "CFLAGS", "CPPFLAGS", "CMAKE_", "ARFLAGS",
                                 "CARGO_PROFILE_", "CARGO_BUILD_", "CARGO_ENCODED_RUSTFLAGS"))
                or k in ("RUSTFLAGS", "HOST", "TARGET", "AR", "LDFLAGS", "ImageOS", "ImageVersion")
                or (k.startswith("CARGO_TARGET_") and k != "CARGO_TARGET_DIR")},
    }
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def package_id(metadata):
    # This build script links one static archive and uses checked-in bindings.
    # Other versions or bindgen may require additional generated files.
    # A path-patched dependency's source can change without changing Cargo.lock.
    if any(p["source"] is None and p["id"] != metadata["resolve"]["root"]
           for p in metadata["packages"]):
        return None
    for package in metadata["packages"]:
        if (package["name"], package["version"], package["links"], package["source"]) == (
            "z3-sys", "0.14.2", "z3", "registry+https://github.com/rust-lang/crates.io-index"
        ):
            node = next(n for n in metadata["resolve"]["nodes"] if n["id"] == package["id"])
            if set(node["features"]) == {"vendored"}:
                return package["id"]
    return None


def native_build(metadata):
    return (not os.environ.get("Z3_SRC_SOURCE_DIR")
            and not os.environ.get("Z3_SYS_Z3_VERSION")
            and (not os.environ.get("CARGO_BUILD_TARGET") or os.environ["CARGO_BUILD_TARGET"] == host())
            and package_id(metadata))


def digest(archive):
    with archive.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def supported_libs(libs):
    return libs in (["static=z3", "stdc++"], ["static=z3", "c++"], ["static=z3"])


def version_metadata(out):
    # Cargo's JSON build-script-executed event omits links metadata. Read the
    # saved stdout from the same build that produced the archive.
    try:
        lines = (out.parent / "output").read_text().splitlines()
    except (OSError, UnicodeError):
        return None
    fields = {}
    for line in lines:
        if line.startswith(("cargo:version_", "cargo:min_supported_")):
            key, _, value = line.removeprefix("cargo:").partition("=")
            if key in fields:
                return None
            fields[key] = value
    return fields if fields == VERSION_METADATA else None


def build(directory):
    directory.mkdir(parents=True, exist_ok=True)
    archive = directory / "libz3.a"
    manifest = directory / "manifest.json"
    manifest.unlink(missing_ok=True)
    archive.unlink(missing_ok=True)
    metadata = json.loads(output("cargo", "metadata", "--locked", "--format-version", "1", "--all-features"))
    package = native_build(metadata)
    if not package:
        print("No compatible bundled Z3 dependency; shards will build normally.")
        return

    command = ["cargo", "check", "--locked", "--profile", "test", "--all-features", "--lib",
               "--message-format=json-render-diagnostics"]
    instructions = None
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as cargo:
        for line in cargo.stdout:
            message = json.loads(line)
            if message.get("reason") == "build-script-executed" and message["package_id"] == package:
                instructions = message
        if cargo.wait():
            raise SystemExit("Cargo failed while building the bundled Z3 library")
    if instructions and not instructions["cfgs"] and not instructions["env"]:
        out = Path(instructions["out_dir"])
        versions = version_metadata(out)
        for libdir in (out / "lib", out / "lib64"):
            library = libdir / archive.name
            if instructions["linked_paths"] == [f"native={libdir}"] and library.is_file():
                libs = instructions["linked_libs"]
                if supported_libs(libs) and versions:
                    try:
                        os.link(library, archive)
                    except OSError:
                        shutil.copyfile(library, archive)
                    manifest.write_text(json.dumps({"key": fingerprint(), "libs": libs, "versions": versions,
                                                    "sha256": digest(archive)}))
                    return
    print("Unrecognized Z3 build output; shards will build normally.")


def cargo_config(directory, metadata):
    """Return Cargo CLI config arguments for this shard, or use its normal build."""
    try:
        manifest = json.loads((directory / "manifest.json").read_text())
        archive = (directory / "libz3.a").resolve()
        if (native_build(metadata) and supported_libs(manifest["libs"]) and manifest["versions"] == VERSION_METADATA
                and manifest["key"] == fingerprint()
                and manifest["sha256"] == digest(archive)):
            section = f"target.{host()}.z3"
            config = ["--config", f"{section}.rustc-link-lib={json.dumps(manifest['libs'])}",
                      "--config", f"{section}.rustc-link-search={json.dumps(['native=' + str(archive.parent)])}"]
            for key, value in manifest["versions"].items():
                config.extend(["--config", f"{section}.{key}={json.dumps(value)}"])
            return config
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Shared Z3 unavailable: {error}", flush=True)
    print("Using Cargo's normal bundled Z3 build.", flush=True)
    return []


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("key")
    commands.add_parser("build").add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "key":
        print(fingerprint())
    else:
        build(args.directory)
