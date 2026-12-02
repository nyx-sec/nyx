<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# Python security scanning with Nyx

Scan Python code for security issues. Nyx follows Flask and Django request data through helper modules to operations such as SQL execution and file access.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Stable](../language-maturity.md) |
| Source extensions | `.py` |
| Examples of modeled libraries and frameworks | Flask, Django |

## What Nyx models

- Follows Flask and Django request data into project helpers.
- Distinguishes separate calls to the same helper when one receives request data and the other receives a constant.
- Accounts for the shell option at recognized subprocess calls.

## Review a scan

Scan a Python service from its root. When a SQL finding crosses modules, review the request source and query location in the JSON trace, then check that request values are bound as parameters.

```sh
nyx scan . --no-verify --format json
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/tests/cross_file_context_tests.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Authorization checks depend on recognized views, ORM calls, and guard patterns. Project-specific permission helpers can require configuration.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
