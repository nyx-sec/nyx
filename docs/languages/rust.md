<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# Rust security scanning with Nyx

Scan Rust services with Nyx. Review security findings in Axum and Actix handlers, sqlx queries, HTTP client calls, and filesystem operations.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Stable](../language-maturity.md) |
| Source extensions | `.rs` |
| Examples of modeled libraries and frameworks | Axum, Actix Web, sqlx, reqwest |

## What Nyx models

- Distinguishes text passed to sqlx queries from values bound to them.
- Models filesystem paths and written bytes as different argument roles.
- Exercises path-check helpers that return an Option and callers that branch on it.

## Review a scan

Scan a Rust service whose handlers share a filesystem helper. Use the source-to-sink trace to check whether a reported path was validated before the filesystem call.

```sh
nyx scan . --no-verify --format json
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/src/labels/rust.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Native calls through FFI can take the flow outside the Rust code the analyzer can follow.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
