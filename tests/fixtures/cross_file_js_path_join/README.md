# cross_file_js_path_join

## Purpose
A helper joins its parameter into a path with the imported `path` module
and sends the file. The `/docs` route passes request input to it; the
`/logo` route passes a constant to a helper of the same shape. The
`/upload` route passes request input to a helper that runs it through
`sanitize-filename` first.

## Expectations
- **required**: `taint-unsanitised-flow` (≥1), the flow into `docs.js`
- **forbidden**: `taint-unsanitised-flow` in `assets.js` and `uploads.js`
- **noise_budget**: max_total=6, max_high=3
