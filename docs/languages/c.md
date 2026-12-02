<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# C security scanning with Nyx

Scan C source with Nyx Preview support. Review direct flows into modeled stdio and libcurl calls and look for resource-handling errors.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Preview](../language-maturity.md) |
| Source extensions | `.c` |
| Examples of modeled libraries and frameworks | stdio, libcurl |

## What Nyx models

- Distinguishes format strings from ordinary arguments at modeled stdio calls such as fprintf.
- Tracks recognized resource lifecycle transitions such as closing the same resource twice.

## Review a scan

Scan a C application and review findings at logging calls. Check whether the reported argument controls the format string or is passed as data.

```sh
nyx scan . --no-verify --format json
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/src/labels/c.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Indirect calls, arbitrary pointer aliasing, and array element updates can break traces. The scanner skips ambiguous .h headers.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
