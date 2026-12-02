#!/usr/bin/env python3
"""Regenerate or check the public Markdown derived from capabilities.json."""

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
START = "<!-- capabilities:languages:start -->"
END = "<!-- capabilities:languages:end -->"
PAGE_NOTICE = "<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->"


def language_table(data, *, detail=False, links=False):
    header = "| Support tier | Languages |"
    divider = "| --- | --- |"
    if detail:
        header += " What to expect |"
        divider += " --- |"
    rows = [header, divider]
    for tier in data["language_tiers"]:
        names = [
            f"[{language['name']}](languages/{language['id']}.md)" if links else language["name"]
            for language in data["languages"]
            if language["tier"] == tier["id"]
        ]
        row = f"| {tier['name']} | {', '.join(names)} |"
        if detail:
            row += f" {tier['description']} |"
        rows.append(row)
    return "\n".join(rows)


def language_page(language, tier_name):
    highlights = "\n".join(f"- {item}" for item in language["highlights"])
    limitations = "\n".join(f"- {item}" for item in language["limitations"])
    extensions = ", ".join(f"`.{item}`" for item in language["extensions"])
    models = ", ".join(language["libraries_or_frameworks"])
    example = language["example"]
    return f"""{PAGE_NOTICE}
# {language["name"]} security scanning with Nyx

{language["description"]}

| Coverage | Details |
| --- | --- |
| Static analysis tier | [{tier_name}](../language-maturity.md) |
| Source extensions | {extensions} |
| Examples of modeled libraries and frameworks | {models} |

## What Nyx models

{highlights}

## Review a scan

{example["summary"]}

```sh
{example["command"]}
```

[Implementation or test evidence]({example["source"]}) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

{limitations}

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
"""


def section(path, body):
    original = path.read_text(encoding="utf-8")
    before, start, rest = original.partition(START)
    _, end, after = rest.partition(END)
    if not start or not end or START in after or END in after:
        raise ValueError(f"Missing or duplicate language table markers in {path}")
    return f"{before}{START}\n{body}\n{END}{after}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Regenerate derived Markdown")
    args = parser.parse_args()

    data = json.loads((DOCS / "capabilities.json").read_text(encoding="utf-8"))
    package = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["package"]
    book = tomllib.loads((ROOT / "book.toml").read_text(encoding="utf-8"))["book"]
    tiers = {item["id"]: item["name"] for item in data["language_tiers"]}
    languages = data["languages"]
    identifiers = {item["id"] for item in languages}
    inventory = {
        path.stem
        for path in (DOCS / "languages").glob("*.md")
        if path.read_text(encoding="utf-8").startswith(PAGE_NOTICE)
    }
    summary = (DOCS / "SUMMARY.md").read_text(encoding="utf-8")
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    readme = ROOT / "README.md"
    maturity = DOCS / "language-maturity.md"
    index = DOCS / "languages.md"
    generated = {
        readme: section(readme, language_table(data)),
        maturity: section(maturity, language_table(data, detail=True, links=True)),
        index: section(index, language_table(data, detail=True, links=True)),
    }
    failures = []
    if len(identifiers) != len(languages):
        failures.append("capabilities.json contains duplicate language IDs")
    if inventory - identifiers:
        failures.append(f"Remove stale generated language pages: {', '.join(sorted(inventory - identifiers))}")
    for item in languages:
        slug = item["id"]
        if not re.fullmatch(r"[a-z][a-z0-9-]*", slug):
            failures.append(f"Invalid language ID: {slug}")
            continue
        path = DOCS / "languages" / f"{slug}.md"
        generated[path] = language_page(item, tiers[item["tier"]])
        if f"](languages/{slug}.md)" not in summary:
            failures.append(f"SUMMARY.md is missing the {slug} language guide")

    for link in re.findall(r"\]\(([^):#]+\.md)(?:#[^)]*)?\)", summary):
        if not (DOCS / link).is_file():
            failures.append(f"SUMMARY.md links to missing file: {link}")

    for key in ("homepage", "repository", "documentation"):
        if package[key] != data["links"][key]:
            failures.append(f"Cargo.toml {key} differs from capabilities.json")
    if package["license"] != data["license"]:
        failures.append("Cargo.toml license differs from capabilities.json")
    if book["description"] != data["description"] or data["description"] not in generated[readme]:
        failures.append("README.md or book.toml has an outdated product description")
    tag = f"v{package['version']}"
    if not re.search(rf"(?m)^  version:\n(?:(?:    [^\n]*)\n)*?    default: '{re.escape(tag)}'$", action):
        failures.append(f"action.yml default binary tag differs from Cargo.toml ({tag})")

    for path, expected in generated.items():
        if path.is_file() and path.read_text(encoding="utf-8") == expected:
            continue
        if args.write:
            path.write_text(expected, encoding="utf-8")
        else:
            failures.append(f"Stale generated content in {path.relative_to(ROOT)}")

    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        print("Run python3 scripts/check-public-docs.py --write to refresh generated content.", file=sys.stderr)
        return 1
    print(f"Public capability checks passed for {len(languages)} languages.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
