<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# PHP security scanning with Nyx

Scan PHP and Laravel projects with Nyx. Follow request input into raw database queries, outbound requests, and file operations.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Stable](../language-maturity.md) |
| Source extensions | `.php` |
| Examples of modeled libraries and frameworks | PDO, Laravel |

## What Nyx models

- Separates SQL text from values bound to prepared PDO queries.
- Models raw Laravel Eloquent queries and the Laravel HTTP facade.
- Exercises closures and path validation across functions in static fixtures.

## Review a scan

Scan a PHP application while reviewing a migration to prepared statements. Inspect the reported SQL sinks and verify that user-controlled values reach bound parameters.

```sh
nyx scan . --no-verify --format json
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/src/labels/php.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Coverage depends on the APIs Nyx recognizes. Custom database wrappers can require rules for their argument roles, and PHP is outside the standalone framework authorization pass.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
