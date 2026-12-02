<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# Ruby security scanning with Nyx

Scan Ruby and Rails applications with Nyx. Review ownership checks, OpenURI calls, and how data flows through Ruby exception-handling paths.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Stable](../language-maturity.md) |
| Source extensions | `.rb` |
| Examples of modeled libraries and frameworks | Rails, OpenURI |

## What Nyx models

- Recognizes URI.open and OpenURI.open_uri as outbound request sinks.
- Tracks exception edges through begin, rescue, and ensure.
- Reads Rails authorization filters, including literal only and except action lists.

## Review a scan

Scan a Rails application after changing a controller filter. For a missing-ownership finding, review the reported controller action and check where it authorizes the database record.

```sh
nyx scan . --no-verify --format json
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/src/auth_analysis/extract/rails.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Rails filter coverage relies on action lists Nyx can read statically. Filter actions computed at runtime can leave guard coverage uncertain.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
