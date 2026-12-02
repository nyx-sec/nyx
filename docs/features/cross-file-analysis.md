# Cross-file taint analysis

Nyx follows data from a source to a sink through resolved calls, including
calls into another file. This helps when a route, validation logic and a
database, file or response operation live in different modules.

## Scan a two-file example

Save the following in a temporary directory. The scanner reads the files as
text. The example starts no server and requires no JavaScript dependencies.

`handler.js`

```javascript
import { render } from './view.js';

export function preview(req, res) {
  return render(res, req.query.title);
}
```

`view.js`

```javascript
export function render(res, title) {
  res.send(`<h1>${title}</h1>`);
}
```

From that directory:

```sh
nyx scan . --no-verify --index off --quiet
nyx scan . --no-verify --index off --format json --quiet > nyx.json
```

Nyx 0.9.0 reports `taint-unsanitised-flow` at `view.js:2:3`. It attributes
the source to `req.query.title` at `handler.js:4:22`. For HTML text, look for
a template engine that escapes the value in context before rendering it.
JSON records both locations in `findings[].evidence`.

## What crosses the boundary

The first pass extracts function summaries from parsed files. The second pass
uses resolved calls and summaries to connect values and guards. Recursive
groups are analyzed within an iteration budget. Runtime-selected methods,
unmodeled wrappers and language boundaries can leave gaps.

[Architecture](../architecture.md) · [Taint concepts](taint-analysis.md) ·
[JSON fields](../output.md#json)
