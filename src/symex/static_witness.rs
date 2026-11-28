//! Static scans retain path feasibility without constructing concrete inputs.
use crate::cfg::Cfg;
use crate::evidence::FlowStepKind;
use crate::labels::Cap;
use crate::ssa::ir::SsaBody;
use crate::symbol::Lang;
use crate::taint::Finding;

use super::state::SymbolicState;
use super::strings::{StringOperandSource, classify_transform_method};

/// Concrete witnesses are unavailable in the static-only build.
pub fn extract_witness(
    _state: &SymbolicState,
    _finding: &Finding,
    _ssa: &SsaBody,
    _cfg: &Cfg,
) -> Option<String> {
    None
}

/// Explain the closest mismatched transform on the reconstructed taint flow.
pub(crate) fn transform_mismatch_note(
    finding: &Finding,
    cfg: &Cfg,
    lang: Lang,
    sink_cap: Cap,
) -> Option<String> {
    if sink_cap.is_empty() {
        return None;
    }
    finding.flow_steps.windows(2).rev().find_map(|steps| {
        let operand = steps[0].var_name.as_ref()?;
        let step = &steps[1];
        if !matches!(step.op_kind, FlowStepKind::Call) {
            return None;
        }
        let call = &cfg.node_weight(step.cfg_node)?.call;
        let transform = classify_transform_method(call.callee.as_deref()?, lang)?;
        let neutralizes = transform.kind.verified_cap();
        if neutralizes.is_empty() || sink_cap.intersects(neutralizes) {
            return None;
        }
        let on_operand = match transform.operand_source {
            StringOperandSource::FirstArg => call
                .arg_uses
                .first()
                .is_some_and(|uses| uses.contains(operand)),
            StringOperandSource::Receiver => call.receiver.as_ref() == Some(operand),
        };
        on_operand.then(|| {
            format!(
                "[transform note: {} does not match sink neutralization class ({})]",
                transform.kind.display_name(),
                cap_description(sink_cap),
            )
        })
    })
}

/// Human-readable description of the primary cap in a sink's cap set.
fn cap_description(cap: Cap) -> &'static str {
    if cap.intersects(Cap::SQL_QUERY) {
        "sql_escape"
    } else if cap.intersects(Cap::HTML_ESCAPE) {
        "html_escape"
    } else if cap.intersects(Cap::SHELL_ESCAPE) {
        "shell_escape"
    } else if cap.intersects(Cap::URL_ENCODE) {
        "url_encode"
    } else if cap.intersects(Cap::FILE_IO) {
        "path_sanitization"
    } else if cap.intersects(Cap::SSRF) {
        "url_validation"
    } else if cap.intersects(Cap::CODE_EXEC) {
        "code_execution_sanitization"
    } else {
        "appropriate sanitization"
    }
}
