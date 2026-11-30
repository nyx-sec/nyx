"""Embed the preview payload in the same sandboxed viewer used by Pages."""
import sys
from pathlib import Path

payload, output = map(Path, sys.argv[1:])
template = Path(__file__).with_name("viewer.html").read_text()
# The payload is JSON. Escape every opening angle bracket, including those in
# frontend code and sample data, before placing it in an HTML script element.
data = payload.read_text().replace("<", "\\u003c")
marker = "<!-- offline-payload -->"
if template.count(marker) != 1:
    raise ValueError("Missing offline payload slot in viewer.html")
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(template.replace(marker, f'<script type="application/json" id="preview-data">{data}</script>'))
