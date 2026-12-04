use crate::cfg::*;

/// The format argument of `call`, a C or C++ call to `callee` that a
/// printf-family format gate matched with format position `format` (see
/// [`crate::labels::printf_format_arg`]).  `None` when the callee only
/// shares the library name, and when the format is a string literal: such a
/// call has no format-string flow, whatever its other arguments carry.
/// Only string literals tell the layout apart: a number literal is the size
/// or count of the bounded forms.
pub(in crate::cfg) fn printf_format_arg(call: Node, callee: &str, format: usize) -> Option<usize> {
    let mut string_literals: SmallVec<[bool; 8]> = SmallVec::new();
    if let Some(args) = call.child_by_field_name("arguments") {
        let mut cursor = args.walk();
        string_literals.extend(
            args.named_children(&mut cursor)
                .filter(|arg| !arg.is_extra())
                .map(|arg| {
                    matches!(
                        arg.fkind(),
                        "string_literal" | "concatenated_string" | "raw_string_literal"
                    )
                }),
        );
    }
    let string_literal_at = |pos: usize| string_literals.get(pos).copied().unwrap_or(false);
    crate::labels::printf_format_arg(callee, format, string_literals.len(), string_literal_at)
        .filter(|&pos| !string_literal_at(pos))
}
