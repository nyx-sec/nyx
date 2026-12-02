<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# JavaScript security scanning with Nyx

Scan JavaScript and JSX with Nyx. Follow input through Node.js handlers or browser code and review SQL, redirect, and cross-site scripting findings.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Stable](../language-maturity.md) |
| Source extensions | `.js`, `.jsx`, `.mjs`, `.cjs` |
| Examples of modeled libraries and frameworks | Express, Koa, Fastify |

## What Nyx models

- Models request input from recognized Express, Koa, and Fastify handlers.
- Follows callbacks and HTML sanitizers across files.
- Uses the attribute name when deciding whether a DOM write via setAttribute needs validation.

## Review a scan

Scan a Node.js application and review both ends of an open-redirect finding. Check whether every handler that reaches the redirect validates the destination.

```sh
nyx scan . --no-verify --format json
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/tests/fixtures/cross_file_js_redirect/README.md) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Computed property names can make traces less precise. Standalone authorization analysis focuses on server-side code.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
