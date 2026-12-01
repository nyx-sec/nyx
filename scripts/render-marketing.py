"""Export the browser walkthrough, documentation screenshots and terminal captures."""
import argparse
import json
import shutil
import subprocess
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

from PIL import Image

# Use the same frame as the documentation screenshots.
spec = spec_from_file_location("framer", Path(__file__).with_name("frame-screenshots.py"))
framer = module_from_spec(spec)
spec.loader.exec_module(framer)

DOCS = ("overview", "findings-list", "finding-detail", "explorer", "triage",
        "scans", "scan-detail", "rules", "config")
FPS = 20


def export_gif(path, frames):
    # Keep the original dwell times and give each screen its own color palette.
    images = []
    for frame, _ in frames:
        with Image.open(frame) as image:
            images.append(image.convert("RGB").quantize(256, dither=Image.Dither.NONE))
    images[0].save(path, save_all=True, append_images=images[1:], loop=0,
                   duration=[ms for _, ms in frames], optimize=True, disposal=1)


def ffmpeg(*args):
    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-y",
                    "-filter_complex_threads", "4", "-filter_threads", "4", *args], check=True)


def lossless_clip(manifest, duration, dest):
    # Decode the timestamped PNGs once and normalize both sources before joining them.
    ffmpeg("-safe", "0", "-i", manifest, "-t", str(duration), "-vf",
           f"fps={FPS},scale={framer.INNER_W}:{framer.INNER_H}:flags=lanczos,setsar=1",
           "-c:v", "libx264rgb", "-pix_fmt", "rgb24", "-crf", "0", "-preset", "ultrafast",
           "-threads", "4", dest)


def motion_gif(dest, source, scratch, border=None):
    inputs = ["-i", source]
    framing = ""
    picture = "[0:v]"
    if border:
        inputs += ["-i", border]
        framing = (f"[0:v]pad={framer.OUTER_W}:{framer.OUTER_H}:{framer.PAD_L}:{framer.PAD_T}"
                   "[padded];[padded][1:v]overlay=format=rgb[picture];")
        picture = "[picture]"

    # Separate passes keep memory bounded and apply one palette across the tour.
    palette = scratch / f"{dest.stem}-palette.png"
    ffmpeg(*inputs, "-filter_complex", framing + picture +
           "fps=4,scale=iw/2:ih/2:flags=neighbor,palettegen", "-frames:v", "1", palette)
    palette_input = 2 if border else 1
    ffmpeg(*inputs, "-i", palette, "-filter_complex", framing + picture +
           f"[{palette_input}:v]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle",
           "-loop", "0", dest)


def export_movies(source, site):
    for extension, codec in (
        ("mp4", ["-c:v", "libx264", "-crf", "18", "-movflags", "+faststart"]),
        ("webm", ["-c:v", "libvpx-vp9", "-crf", "25", "-b:v", "0",
                  "-row-mt", "1", "-cpu-used", "4"]),
    ):
        ffmpeg("-i", source, "-vf", "scale=960:596:flags=lanczos,setsar=1",
               "-pix_fmt", "yuv420p", "-an", *codec, "-threads", "4",
               site / f"demo-combo.{extension}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("output", type=Path)
    for flag in ("all", "stills", "gif", "cli", "combo"):
        parser.add_argument("--" + flag, action="store_true")
    parser.add_argument("--site-media", type=Path)
    args = parser.parse_args()
    scratch, output, site = args.scratch, args.output, args.site_media
    output.mkdir(parents=True, exist_ok=True)
    if site:
        site.mkdir(parents=True, exist_ok=True)
    gradient = framer.make_gradient(framer.OUTER_W, framer.OUTER_H)
    framed_dir = scratch / "framed"
    framed_dir.mkdir(exist_ok=True)

    def framed(path):
        dest = framed_dir / path.name
        if not dest.exists():
            with Image.open(path) as image:
                framer.compose_frame(image.convert("RGB"), gradient).save(dest)
        return dest

    def pair(stem, source):
        shutil.copyfile(source, stem.with_name(stem.name + "_raw.png"))
        shutil.copyfile(framed(source), stem.with_suffix(".png"))

    if args.all or args.stills:
        docs = output / "docs"
        docs.mkdir(exist_ok=True)
        for name in DOCS:
            source = scratch / f"serve-{name}.png"
            pair(docs / source.stem, source)
            if name in ("overview", "finding-detail", "explorer", "triage"):
                shutil.copyfile(framed(source), output / f"{name}.png")
            if site and name in ("overview", "finding-detail"):
                shutil.copyfile(source, site / f"{name}.png")
                with Image.open(source) as image:
                    image.save(site / f"{name}.webp", lossless=True, method=6)
    if args.all or args.gif or args.combo:
        tour = scratch / "walkthrough.mkv"
        duration = json.loads((scratch / "walkthrough.json").read_text())["duration"]
        lossless_clip(scratch / "walkthrough.ffconcat", duration, tour)
    if args.all or args.gif:
        motion_gif(output / "demo_raw.gif", tour, scratch)
        border = scratch / "walkthrough-border.png"
        overlay = gradient.convert("RGBA")
        hole = framer.round_corners(Image.new("RGB", (framer.INNER_W, framer.INNER_H)),
                                    framer.CORNER_RADIUS).getchannel("A")
        overlay.paste((0, 0, 0, 0), (framer.PAD_L, framer.PAD_T), hole)
        overlay.save(border)
        motion_gif(output / "demo.gif", tour, scratch, border)
    if args.all or args.cli or args.combo:
        terminal = [(scratch / item["file"], item["ms"])
                    for item in json.loads((scratch / "terminal.json").read_text())]
        if args.all or args.cli:
            poster = scratch / "terminal-poster.png"
            shutil.copyfile(poster, output / "cli-scan_raw.png")
            with Image.open(poster) as image:
                framer.compose_frame_natural(image.convert("RGB")).save(output / "cli-scan.png")
            export_gif(output / "cli-scan_raw.gif", terminal)
            export_gif(output / "cli-scan.gif", [(framed(path), ms) for path, ms in terminal])
            if site:
                shutil.copyfile(output / "cli-scan_raw.gif", site / "cli-scan.gif")
        if args.all or args.combo:
            # Open the site tour on real scan output, including for readers
            # whose browser freezes animation on the first frame.
            intro = terminal[-2:]
            lines = ["ffconcat version 1.0"]
            for path, ms in intro:
                lines.extend([f"file '{path.name}'", f"duration {ms / 1000:.3f}"])
            lines.append(f"file '{intro[-1][0].name}'")
            intro_manifest = scratch / "intro.ffconcat"
            intro_manifest.write_text("\n".join(lines) + "\n")
            intro_clip = scratch / "intro.mkv"
            lossless_clip(intro_manifest, sum(ms for _, ms in intro) / 1000, intro_clip)
            combo = scratch / "combo.ffconcat"
            combo.write_text(f"ffconcat version 1.0\nfile '{intro_clip.name}'\nfile '{tour.name}'\n")
            motion_gif(output / "demo-combo.gif", combo, scratch)
            if site:
                shutil.copyfile(output / "demo-combo.gif", site / "demo-combo.gif")
                export_movies(combo, site)
                with Image.open(scratch / "serve-overview.png") as image:
                    image.resize((960, 596), Image.Resampling.LANCZOS).save(
                        site / "demo-combo-poster.webp", quality=90)


if __name__ == "__main__":
    main()
