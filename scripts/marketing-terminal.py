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
    output = output.replace(str(worktree) + "\n", ".\n")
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


def quality_example(directory):
    project = directory / "reading-list"
    project.mkdir()
    (project / "reading.rs").write_text(
        "pub fn bookends(titles: &[String]) -> (&str, &str) {\n"
        "    let first = titles.first().unwrap();\n"
        "    let last = titles.last().unwrap();\n"
        "    (first, last)\n"
        "}\n\n"
        "pub fn shelf_number(label: &str) -> usize {\n"
        '    label.parse().expect("numeric shelf label")\n'
        "}\n"
    )
    return project


def scan_frames(output):
    command = shlex.join(COMMAND)
    for end in range(0, len(command), 3):
        yield [PROMPT + command[:end] + "▏"], 200 if end == 0 else 90
    yield [PROMPT + command + "▏"], 450
    transcript = [PROMPT + command, "", *output]
    for stop in (8, 16):
        if stop < len(transcript):
            yield transcript[:stop], 1000
    yield transcript, 2400


def type_command(history, command):
    yield [*history, PROMPT + "▏"], 400
    for end in range(1, len(command) + 1):
        yield [*history, PROMPT + command[:end] + "▏"], 150 if end < len(command) else 650
    yield [*history, PROMPT + command], 400


def combo_frames(output):
    yield from type_command([], "nyx scan")
    transcript = [PROMPT + "nyx scan", "", *output]
    if len(transcript) > 8:
        yield transcript[:8], 750
    for stop in range(20, len(transcript), 3):
        yield transcript[:stop], 4000 if stop == 20 else 150
    yield transcript, 5500
    yield from type_command([*transcript, ""], "nyx serve")


def record_frames(sequence, out, width, height, name):
    frames = []
    for lines, ms in sequence:
        file = f"{name}-{len(frames):02d}.png"
        render(lines, out / file, width, height)
        frames.append({"file": file, "ms": ms})
    (out / f"{name}.json").write_text(json.dumps(frames, indent=2) + "\n")


def record_baseline(binary, project, environment):
    src = project / "src"
    src.mkdir(parents=True)
    (project / "Cargo.toml").write_text(
        '[package]\nname = "bookshelf"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (src / "lib.rs").write_text("pub mod author;\npub mod genre;\npub mod title;\n")
    unwrap = "pub fn label(value: Option<&str>) -> &str {\n    value.unwrap()\n}\n"
    fallback = unwrap.replace("unwrap()", "unwrap_or_default()")
    (src / "author.rs").write_text(unwrap)
    (src / "genre.rs").write_text(unwrap)
    (src / "title.rs").write_text(fallback)

    scan = [*COMMAND[1:], "--include-quality"]
    capture(binary, [*scan, "--baseline-write", "baseline.json"], project, environment)
    (src / "author.rs").write_text(fallback)
    (src / "title.rs").write_text(unwrap)
    lines, _ = capture(binary, [*scan, "--baseline", "baseline.json"], project, environment)
    start = next(i for i, line in enumerate(lines) if "Baseline comparison" in line)
    return lines[start:]


def surface_example(parent):
    project = parent / "catalog"
    project.mkdir()
    (project / "app.py").write_text(
        'from flask import Flask\n\napp = Flask(__name__)\n\n'
        '@app.get("/health")\ndef health():\n    return "ok"\n\n'
        '@app.get("/books")\ndef books():\n    return ["The Odyssey"]\n'
    )
    return project


def config_directory(environment):
    if sys.platform == "darwin":
        return Path(environment["HOME"]) / "Library/Application Support/nyx"
    return Path(environment["XDG_CONFIG_HOME"]) / "nyx"


def record_docs(binary, worktree, environment, docs, width, examples):
    examples.mkdir()
    docs.mkdir(parents=True, exist_ok=True)
    screenshots = [("cli-baseline", record_baseline(binary, examples / "bookshelf", environment))]
    for name, project, arguments, expected in [
        ("cli-failon", worktree, [*COMMAND[1:], "--fail-on", "HIGH"], 1),
        ("cli-idxstatus", worktree, ["index", "status", "."], 0),
        ("cli-explain-engine", worktree, ["scan", ".", "--engine-profile", "deep", "--explain-engine"], 0),
        ("cli-rollup-tail", quality_example(examples), COMMAND[1:], 0),
        ("cli-rules-list", worktree, ["rules", "list", "--lang", "c", "--kind", "sanitizer"], 0),
        ("cli-surface", surface_example(examples), ["surface", ".", "--build"], 0),
        ("cli-configshow", worktree, ["config", "show"], 0),
    ]:
        if name == "cli-configshow":
            # Stage overrides only after capturing the default scan and index.
            config = config_directory(environment)
            config.mkdir(parents=True, exist_ok=True)
            (config / "nyx.local").write_text(
                '[scanner]\nmode = "taint"\nmin_severity = "Medium"\n\n'
                '[output]\nmax_low = 5\n\n[analysis.engine]\nbackwards_analysis = true\n'
            )
        lines, status = capture(binary, arguments, project, environment, expected)
        lines = [PROMPT + shlex.join(["nyx", *arguments]), "", *lines]
        if name == "cli-failon":
            lines += ["", PROMPT + "echo $?", str(status)]
        screenshots.append((name, lines))

    paths = []
    for name, lines in screenshots:
        path = docs / (name + ".png")
        render(lines, path, width)
        shutil.copyfile(path, docs / (name + "_raw.png"))
        paths.append(path)
    subprocess.run([sys.executable, SCRIPTS / "frame-screenshots.py", "--natural", *paths], check=True)


def record(binary, project, out, width, height, docs, combo):
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nyx-terminal-") as temp:
        scratch = Path(temp).resolve()
        # Keep the fixture's sources and project name, with an independent index.
        worktree = shutil.copytree(project, scratch / "project" / project.name,
                                   ignore=shutil.ignore_patterns(".git", ".nyx"))
        # The quickstart's Quality finding exercises the scan summary's filter count.
        (worktree / "limit.rs").write_text(
            "pub fn limit(value: Option<u32>) -> u32 {\n    value.unwrap()\n}\n"
        )
        capture_home = scratch / "home"
        capture_home.mkdir()
        environment = {key: value for key, value in os.environ.items() if not key.startswith("NYX_")}
        environment.update(HOME=str(capture_home), XDG_CONFIG_HOME=str(capture_home / ".config"),
                           XDG_DATA_HOME=str(capture_home / ".local/share"), XDG_CACHE_HOME=str(capture_home / ".cache"),
                           XDG_STATE_HOME=str(capture_home / ".local/state"), CLICOLOR_FORCE="1", TERM="xterm-256color")
        if combo:
            # The demo runs the plain scan command with static analysis configured.
            config = config_directory(environment)
            config.mkdir(parents=True, exist_ok=True)
            (config / "nyx.local").write_text("[scanner]\nverify = false\n")
            output, _ = capture(binary, ["scan"], worktree, environment)
            record_frames(combo_frames(output), out, width, height, "combo-terminal")
        if docs or not combo:
            output, _ = capture(binary, COMMAND[1:], worktree, environment)
            record_frames(scan_frames(output), out, width, height, "terminal")
            if docs:
                render([PROMPT + shlex.join(COMMAND), "", *output], out / "terminal-poster.png", width)
                record_docs(binary, worktree, environment, docs, width, scratch / "examples")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--docs-dir", type=Path, help="Export the CLI reference screenshots here")
    parser.add_argument("--combo", action="store_true", help="Record the scan-to-browser terminal sequence")
    parser.add_argument("--width", type=int, default=1600)
    parser.add_argument("--height", type=int, default=992)
    args = parser.parse_args()
    record(args.binary.resolve(), args.project.resolve(), args.out, args.width, args.height, args.docs_dir, args.combo)
