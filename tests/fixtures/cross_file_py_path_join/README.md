# cross_file_py_path_join

## Purpose
A helper joins its parameter into a path with `os.path.join` and opens it.
The `/report` view passes request input to it; the `/banner` view passes a
constant to a helper of the same shape. The `/upload` view passes request
input to a helper that runs it through werkzeug's `secure_filename` first.

## Expectations
- **required**: `taint-unsanitised-flow` (≥1), the flow into `reports.py`
- **forbidden**: `taint-unsanitised-flow` in `banners.py` and `uploads.py`
- **noise_budget**: max_total=6, max_high=3
