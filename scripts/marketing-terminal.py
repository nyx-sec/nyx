"""Record a static Nyx scan as terminal frames for the marketing walkthrough."""

import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile


COMMAND = ["nyx", "scan", ".", "--no-verify"]
PROMPT = "\x1b[36m$\x1b[0m "
SCRIPTS = Path(__file__).resolve().parent
LINE_HEIGHT = 1.20


def capture(binary, arguments, worktree, environment, exit_code=0):
    result = subprocess.run([binary, *arguments], cwd=worktree, env=environment,
                            capture_output=True, text=True, timeout=60)
    if result.returncode != exit_code:
        raise RuntimeError(f"nyx {shlex.join(arguments)} exited with {result.returncode}, "
                           f"expected {exit_code}\n{result.stderr.strip()}")
    if not result.stdout.strip():
        raise RuntimeError(f"nyx {shlex.join(arguments)} produced no terminal output")
    # The image shows paths relative to the command's directory or the
    # temporary user's home. The index location varies by operating system.
    output = result.stdout.replace(str(worktree) + os.sep, "")
    output = output.replace(environment["HOME"] + os.sep, "~/")
    merged = subprocess.run([sys.executable, SCRIPTS / "sgr-merge.py"],
                            input=output, text=True, capture_output=True, check=True)
    return merged.stdout.rstrip().splitlines(), result.returncode


def render(lines, path, width, height=None):
    font_size = max(12, round(width * 0.0145))
    padding = round(width * 0.026)
    dimensions = ["--width", str(width)]
    if height is not None:
        dimensions.extend(["--height", str(height)])
        rows = max(3, int((height - 2 * padding) / (font_size * LINE_HEIGHT)) - 1)
        lines = lines[-rows:]
    subprocess.run(["freeze", "--language", "ansi", "--font.family", "monospace",
                    "--font.size", str(font_size), "--line-height", str(LINE_HEIGHT),
                    "--padding", str(padding), "--margin", "0", "--background", "#131b22",
                    *dimensions, "--output", str(path)],
                   input="\n".join(lines) + "\n", text=True, stdout=subprocess.DEVNULL, check=True)


def record_frames(output, out, width, height):
    command = shlex.join(COMMAND)
    frames = []

    def save(lines, ms):
        file = f"terminal-{len(frames):02d}.png"
        render(lines, out / file, width, height)
        frames.append({"file": file, "ms": ms})

    for end in range(0, len(command), 3):
        save([PROMPT + command[:end] + "▏"], 200 if end == 0 else 90)
    save([PROMPT + command + "▏"], 450)
    transcript = [PROMPT + command, "", *output]
    for stop in (8, 16):
        if stop < len(transcript):
            save(transcript[:stop], 1000)
    save(transcript, 2400)
    (out / "terminal.json").write_text(json.dumps(frames, indent=2) + "\n")


def record_docs(binary, worktree, environment, docs, width):
    docs.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, arguments, expected in [
        ("cli-failon", [*COMMAND[1:], "--fail-on", "HIGH"], 1),
        ("cli-idxstatus", ["index", "status", "."], 0),
        ("cli-explain-engine", ["scan", ".", "--engine-profile", "deep", "--explain-engine"], 0),
        ("cli-configshow", ["config", "show"], 0),
    ]:
        if name == "cli-configshow":
            # Stage overrides only after capturing the default scan and index.
            config = (Path(environment["HOME"]) / "Library/Application Support/nyx"
                      if sys.platform == "darwin" else Path(environment["XDG_CONFIG_HOME"]) / "nyx")
            config.mkdir(parents=True, exist_ok=True)
            (config / "nyx.local").write_text(
                '[scanner]\nmode = "taint"\nmin_severity = "Medium"\n\n'
                '[output]\nmax_low = 5\n\n[analysis.engine]\nbackwards_analysis = true\n'
            )
        lines, status = capture(binary, arguments, worktree, environment, expected)
        lines = [PROMPT + shlex.join(["nyx", *arguments]), "", *lines]
        if name == "cli-failon":
            lines += ["", PROMPT + "echo $?", str(status)]
        path = docs / (name + ".png")
        render(lines, path, width)
        shutil.copyfile(path, docs / (name + "_raw.png"))
        paths.append(path)
    subprocess.run([sys.executable, SCRIPTS / "frame-screenshots.py", "--natural", *paths], check=True)


def record(binary, project, out, width, height, docs):
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nyx-terminal-") as temp:
        scratch = Path(temp).resolve()
        # Keep the fixture's sources and project name, with an independent index.
        worktree = shutil.copytree(project, scratch / "project" / project.name,
                                   ignore=shutil.ignore_patterns(".git", ".nyx"))
        capture_home = scratch / "home"
        capture_home.mkdir()
        environment = {key: value for key, value in os.environ.items() if not key.startswith("NYX_")}
        environment.update(HOME=str(capture_home), XDG_CONFIG_HOME=str(capture_home / ".config"),
                           XDG_DATA_HOME=str(capture_home / ".local/share"), XDG_CACHE_HOME=str(capture_home / ".cache"),
                           XDG_STATE_HOME=str(capture_home / ".local/state"), CLICOLOR_FORCE="1", TERM="xterm-256color")
        output, _ = capture(binary, COMMAND[1:], worktree, environment)
        record_frames(output, out, width, height)
        if docs:
            render([PROMPT + shlex.join(COMMAND), "", *output], out / "terminal-poster.png", width)
            record_docs(binary, worktree, environment, docs, width)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--docs-dir", type=Path, help="Export the four specialized CLI screenshot pairs here")
    parser.add_argument("--width", type=int, default=1600)
    parser.add_argument("--height", type=int, default=992)
    args = parser.parse_args()
    record(args.binary.resolve(), args.project.resolve(), args.out, args.width, args.height, args.docs_dir)
