use crate::cfg::*;

use crate::summary::field_flow::PhpFilterEffect;

/// PHP `filter_input($type, $name, $filter)` and `filter_var($v, $filter)`:
/// the labels the call earns from its filter argument, or `None` when `call`
/// is neither builtin or its filter is not a named `FILTER_*` constant (or is
/// `FILTER_CALLBACK`, whose callback decides).  The
/// call then keeps the flat label rule (`Sanitizer(all)` for both).  A
/// wrapper that forwards its own filter argument gets a
/// [`crate::summary::field_flow::ForwardedFilter`] summary instead, which
/// each call site evaluates with the filter it names.
///
/// `filter_input` reads the request (`INPUT_GET`, `INPUT_POST`, ...), the
/// same boundary as the superglobals.  It is a Source unless the filter
/// reduces the value to a scalar; an HTML-encoding filter leaves every cap
/// but `HTML_ESCAPE`.
///
/// `filter_var` clears only what its filter guarantees: everything for the
/// scalar validators, `HTML_ESCAPE` for the HTML-safe sanitizers,
/// `URL_ENCODE` for `FILTER_SANITIZE_ENCODED`, and nothing for the default
/// filter or the e-mail / URL validators, which accept quotes.
pub(in crate::cfg) fn php_filter_call_labels(
    call: Node,
    code: &[u8],
) -> Option<SmallVec<[DataLabel; 2]>> {
    if call.fkind() != "function_call_expression" {
        return None;
    }
    let name = call
        .child_by_field_name("function")
        .and_then(|f| f.utf8_text(code).ok())?;
    let name = name.trim_start_matches('\\');
    let (is_input, filter_pos) = if name.eq_ignore_ascii_case("filter_input") {
        (true, 2)
    } else if name.eq_ignore_ascii_case("filter_var") {
        (false, 1)
    } else {
        return None;
    };
    // `None`: the filter is an expression whose value the call site does
    // not name.  An absent filter is `FILTER_DEFAULT`.
    let effect = match php_call_argument(call, code, filter_pos, "filter") {
        Err(()) => None,
        Ok(None) => Some(PhpFilterEffect::Raw),
        Ok(Some(arg)) => match arg.fkind() {
            "name" | "qualified_name" => arg
                .utf8_text(code)
                .ok()
                .and_then(|t| PhpFilterEffect::of_constant(t.rsplit('\\').next().unwrap_or(t))),
            _ => None,
        },
    };
    let mut out: SmallVec<[DataLabel; 2]> = SmallVec::new();
    match (is_input, effect) {
        (true, Some(PhpFilterEffect::Scalar)) => {}
        (true, Some(PhpFilterEffect::HtmlEncoded)) => {
            out.push(DataLabel::Source(Cap::all() & !Cap::HTML_ESCAPE));
        }
        (true, Some(PhpFilterEffect::UrlEncoded)) => {
            out.push(DataLabel::Source(Cap::all() & !Cap::URL_ENCODE));
        }
        // A forwarded filter (`function filterInput($type, $name, $filter)`)
        // keeps the flat label here: the wrapper's callers pass every kind
        // of filter.  The wrapper's summary records the forwarding and each
        // call site applies the filter it names.
        (true, None) => return None,
        (true, Some(PhpFilterEffect::Raw)) => out.push(DataLabel::Source(Cap::all())),
        (false, Some(PhpFilterEffect::Scalar) | None) => {
            out.push(DataLabel::Sanitizer(Cap::all()));
        }
        (false, Some(PhpFilterEffect::HtmlEncoded)) => {
            out.push(DataLabel::Sanitizer(Cap::HTML_ESCAPE));
        }
        (false, Some(PhpFilterEffect::UrlEncoded)) => {
            out.push(DataLabel::Sanitizer(Cap::URL_ENCODE));
        }
        (false, Some(PhpFilterEffect::Raw)) => {}
    }
    Some(out)
}

/// Packed [`CallMeta::php_filter_args`] of a PHP call: the effect code of
/// every positional argument that is a `FILTER_*` constant.
pub(in crate::cfg) fn php_filter_arg_codes(call: Node, code: &[u8]) -> u32 {
    use crate::summary::field_flow::{PHP_FILTER_ARG_SLOTS, PHP_FILTER_CALLBACK_CODE};
    let mut packed = 0u32;
    for pos in 0..PHP_FILTER_ARG_SLOTS {
        let arg = match php_call_argument(call, code, pos, "") {
            Ok(Some(arg)) => arg,
            Ok(None) | Err(()) => break,
        };
        if !matches!(arg.fkind(), "name" | "qualified_name") {
            continue;
        }
        let Ok(text) = arg.utf8_text(code) else {
            continue;
        };
        let constant = text.rsplit('\\').next().unwrap_or(text);
        if !constant.starts_with("FILTER_") {
            continue;
        }
        let effect_code = PhpFilterEffect::of_constant(constant)
            .map_or(PHP_FILTER_CALLBACK_CODE, PhpFilterEffect::code);
        packed |= effect_code << (pos * 4);
    }
    packed
}

/// The value expression of a PHP call's argument at `pos`, or of the named
/// argument `name:` (PHP 8).  `Ok(None)` when the call has no such argument,
/// `Err(())` when an unpacked `...$args` hides the positions.
fn php_call_argument<'a>(
    call: Node<'a>,
    code: &[u8],
    pos: usize,
    name: &str,
) -> Result<Option<Node<'a>>, ()> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Ok(None);
    };
    let mut cursor = args.walk();
    let mut positional = 0usize;
    for arg in args.named_children(&mut cursor) {
        match arg.fkind() {
            "argument" => {}
            "variadic_unpacking" => return Err(()),
            _ => continue,
        }
        let Some(value) = (arg.named_child_count() as u32)
            .checked_sub(1)
            .and_then(|i| arg.named_child(i))
        else {
            continue;
        };
        if value.fkind() == "variadic_unpacking" {
            return Err(());
        }
        if let Some(label) = arg.child_by_field_name("name")
            && label.id() != value.id()
        {
            if label.utf8_text(code).is_ok_and(|t| t == name) {
                return Ok(Some(value));
            }
            continue;
        }
        if positional == pos {
            return Ok(Some(value));
        }
        positional += 1;
    }
    Ok(None)
}
