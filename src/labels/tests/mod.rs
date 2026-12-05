use super::*;

mod classification;
mod framework_rules;
mod gates;
mod matching;
mod registry;

/// No-op keyword arg extractor for tests (JS/TS have no keyword gates).
fn no_kw(_: &str) -> Option<String> {
    None
}

/// No-op kwarg presence check for tests that don't exercise the multi-kwarg path.
fn no_kw_present(_: &str) -> bool {
    false
}

/// Find the first matching gate whose label sink-caps overlap `caps`.
/// Lets tests target a specific gate when a callee carries multiple
/// (e.g. `fetch` is both an SSRF and a `DATA_EXFIL` gate).
fn find_match_with_caps(matches: &[GateMatch], caps: Cap) -> Option<GateMatch> {
    matches
        .iter()
        .find(|m| matches!(m.label, DataLabel::Sink(c) if c.intersects(caps)))
        .copied()
}
