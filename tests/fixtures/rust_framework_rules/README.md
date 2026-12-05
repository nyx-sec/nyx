# rust_framework_rules

## Purpose
Realistic Rust framework rules corpus fixture used as a multi-file scan regression.

## Expectations
- **required**: `taint-unsanitised-flow` (≥3), `taint-open-redirect` (≥1)
- **forbidden**: (none)
- **noise_budget**: max_total=10, max_high=10
