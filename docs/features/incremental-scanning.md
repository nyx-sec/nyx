# Incremental static scanning

Scan a working tree twice from the same path. The first scan builds a local
SQLite index. Subsequent scans can reuse a file's results if its content,
settings and consulted cross-file summaries still match.

```sh
nyx scan . --no-verify
nyx index status .
nyx scan . --no-verify
```

A comment-only change in a helper can leave its callers reusable. A changed
summary can invalidate results for an untouched caller. Use `--index rebuild`
for a fresh index or `--index off` for a scan without cache reuse.

Incremental results depend on the project, engine build and edit. Capture
ordinary cold, no-edit warm and edited scans separately when evaluating speed.

[Pipeline and invalidation](../how-it-works.md) · [Benchmark protocol](../benchmarks.md)
