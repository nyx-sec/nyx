"""Package the built frontend and its recorded sample as inert JSON for the viewer."""
import base64
import json
import sys
from pathlib import Path

dist, snapshot, output = map(Path, sys.argv[1:])
logo = "data:image/png;base64," + base64.b64encode((dist / "logo.png").read_bytes()).decode()
script = (dist / "app.js").read_text().replace('"/logo.png"', json.dumps(logo))
output.write_text(json.dumps({
    "script": script,
    "style": (dist / "style.css").read_text(),
    "runtime": Path(__file__).with_name("runtime.js").read_text(),
    "sample": json.loads(snapshot.read_text()),
}, separators=(",", ":")))
