"""Drop CMake's duplicate Z3 archive while keeping its compiled objects."""

import filecmp
import json
from pathlib import Path
import subprocess


def main():
    command = ["cargo", "metadata", "--format-version", "1", "--no-deps", "--offline"]
    metadata = json.loads(subprocess.check_output(command))
    build_root = Path(metadata.get("build_directory", metadata["target_directory"]))
    # Cargo can put the crate fingerprint in the directory name or a subdirectory.
    for layout in ("*/build/z3-sys-*/out", "*/build/z3-sys/*/out"):
        for out in build_root.glob(layout):
            scratch = out / "build"
            if not (scratch / "CMakeCache.txt").is_file():
                continue
            for installed in out.glob("lib*/libz3*"):
                if installed.name not in ("libz3.a", "libz3.lib", "libz3-static.lib") or not installed.is_file():
                    continue
                # Multi-config generators put one archive in each configuration subdirectory.
                for archive in (scratch / installed.name, *scratch.glob(f"*/{installed.name}")):
                    if archive.is_file() and filecmp.cmp(archive, installed, shallow=False):
                        print(f"Removing duplicate archive {archive}")
                        archive.unlink()


if __name__ == "__main__":
    main()
