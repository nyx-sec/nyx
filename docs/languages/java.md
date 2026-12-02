<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# Java security scanning with Nyx

Scan Java applications with Nyx. Follow Spring request data through helpers to JPA or Hibernate queries, filesystem operations, and other modeled APIs.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Stable](../language-maturity.md) |
| Source extensions | `.java` |
| Examples of modeled libraries and frameworks | Spring, JPA, Hibernate |

## What Nyx models

- Follows recognized input through Spring applications and checks JPA and Hibernate query sinks.
- Uses inferred receiver types and API argument roles, including the path passed to Files.write.
- Exercises URL encoding and switch branches in static analysis fixtures.

## Review a scan

Scan a Spring project after reviewing data-access changes. For a reported flow into a query, inspect the controller and repository call to see which value reaches the query text.

```sh
nyx scan . --no-verify --format sarif > nyx.sarif
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/tests/indexed_parity_tests.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Calls on unusual builder chains depend on whether the analyzer can infer the receiver type. The Java static parser covers .java source files.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
