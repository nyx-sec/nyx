<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# Go security scanning with Nyx

Scan Go services with Nyx. Follow net/http, Gin, and Echo request input across handlers and helpers and review URL and resource-handling findings.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Stable](../language-maturity.md) |
| Source extensions | `.go` |
| Examples of modeled libraries and frameworks | net/http, Gin, Echo |

## What Nyx models

- Distinguishes the URL argument from other arguments at recognized HTTP client calls.
- Models request inputs on typed request and framework contexts.
- Exercises branch feasibility through switch cases and URL escaping in symbolic-execution fixtures.

## Review a scan

Scan a Go web service after changing its outbound-request helper. Review any SSRF finding and check how the handler restricts the destination before passing it to the client.

```sh
nyx scan . --no-verify --format json
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/src/labels/go.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Calls through implicitly satisfied interfaces can lose precision when Nyx cannot enumerate their implementations.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
