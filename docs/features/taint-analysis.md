# Taint analysis with Nyx

Taint analysis connects data from a modeled source, such as a request field, to
a sensitive argument at a sink, such as SQL text passed to a query API. The
argument role matters. A value bound as a SQL parameter has different
semantics from the same value interpolated into the query string.

Review the reported source, the call path and the sink together. A sanitizer
only clears the taint categories it handles. HTML escaping and filesystem
confinement solve different problems.

```sh
nyx scan . --no-verify --format json --quiet > nyx.json
```

For each result, check `findings[].evidence.source`, `sink` and `flow_steps`
where present. Add project-specific sources, sinks and sanitizers when you
can justify their semantics. Dynamic dispatch and unmodeled validation can
affect results.

[Two-file example](cross-file-analysis.md) · [Taint detector reference](../detectors/taint.md) ·
[Custom rules](../configuration.md#custom-rules-for-a-nodejs-project)
