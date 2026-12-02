<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# TypeScript security scanning with Nyx

Scan TypeScript and TSX with Nyx. Follow data through typed application code, server routes, and module boundaries to review security findings.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Stable](../language-maturity.md) |
| Source extensions | `.ts`, `.tsx`, `.mts`, `.cts` |
| Examples of modeled libraries and frameworks | Express, Fastify |

## What Nyx models

- Uses a TSX grammar for source files that contain JSX.
- Exercises discriminated unions, generics, decorated parameters, and interface dispatch in static fixtures.
- Supports prototype-pollution checks for modeled property writes and deep-merge helpers.

## Review a scan

Scan a TypeScript service before exporting its findings to code scanning. Review reported property writes where an externally supplied key reaches a merge or assignment.

```sh
nyx scan . --no-verify --format sarif > nyx.sarif
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/src/labels/typescript.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Values involving any types or as any casts are handled conservatively. The analyzer may keep taint when a more precise type would help resolve the flow.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
