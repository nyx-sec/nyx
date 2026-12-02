<!-- Generated from docs/capabilities.json by scripts/check-public-docs.py. -->
# C++ security scanning with Nyx

Scan C++ source and C++-specific headers with Nyx Preview support. Follow direct flows through class methods and modeled standard library containers.

| Coverage | Details |
| --- | --- |
| Static analysis tier | [Preview](../language-maturity.md) |
| Source extensions | `.cpp`, `.cc`, `.cxx`, `.c++`, `.hpp`, `.hxx`, `.hh`, `.h++` |
| Examples of modeled libraries and frameworks | C++ standard library, libcurl |

## What Nyx models

- Summarizes inline member functions so modeled calls can follow their flows.
- Tracks values through modeled std::vector, std::string, and map operations.
- Recognizes common C++ header extensions such as .hpp and .hh.

## Review a scan

Scan a C++ application during review of a class that stores input for later use. Inspect the finding trace for a modeled container write and read before reviewing the flagged operation.

```sh
nyx scan . --no-verify --format json
```

[Implementation or test evidence](https://github.com/nyx-sec/nyx/blob/master/src/labels/cpp.rs) ·
[Install Nyx](../installation.md) · [Read scan output](../output.md)

## Known limits

- Indirect dispatch, deep pointer aliasing, and arbitrary array mutations can leave gaps. The shared .h extension is outside automatic C++ parsing.

[Language coverage](../languages.md) · [Shared limitations](../limitations.md) ·
[Configuring analysis](../configuration.md)
