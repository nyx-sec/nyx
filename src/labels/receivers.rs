//! Receiver qualification from declared types or file imports.

use super::go;
use smallvec::SmallVec;

#[inline]
pub(super) fn is_python_lang(lang: &str) -> bool {
    lang == "python" || lang == "py"
}

/// Python: the module-qualified spelling of `text` when its leading name is
/// bound by `from M import n [as a]` or `import M as a` in the file being
/// analysed (`from subprocess import check_output` makes `check_output(..)`
/// into `subprocess.check_output`). `None` when the leading name is not an
/// import binding, is bound to itself (`import os`), or no file view is
/// published.
///
/// Label rules are keyed on the qualified callee. The qualified spelling is
/// classified in addition to the written one, so the written one keeps every
/// label it had and an import can only add labels, never take them away.
pub(crate) fn python_import_qualified(text: &str) -> Option<String> {
    let end = text.find(['.', '(', '[', ' ']).unwrap_or(text.len());
    let path = crate::ssa::type_facts::file_import_path(&text[..end])?;
    (path != text[..end]).then(|| format!("{path}{}", &text[end..]))
}

/// Go: `text` with a leading import alias replaced by the package's default
/// name (`text_template.New.Parse` with `text_template "text/template"` is
/// also `template.New.Parse`), which is how the label rules spell it.  Empty
/// when the root is not an aliased import of the file being built, or the
/// function being built rebinds that name (see
/// [`crate::cfg::enter_go_function`]).  Like the Python view, this only adds
/// labels to those of the written text.
pub(crate) fn go_import_qualified(text: &str) -> SmallVec<[String; 2]> {
    let mut out = SmallVec::new();
    let Some(dot) = text.find('.') else {
        return out;
    };
    let root = &text[..dot];
    if root.is_empty() || !root.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return out;
    }
    let Some(import) = crate::cfg::go_import_binding(root).filter(|i| i.aliased) else {
        return out;
    };
    for name in crate::cfg::go_package_names(&import.path) {
        if name != root {
            out.push(format!("{name}{}", &text[dot..]));
        }
    }
    out
}

/// The spellings of `text` with its leading name resolved through the file's
/// imports ([`python_import_qualified`], [`go_import_qualified`]).  Each is
/// classified in addition to the written text.
pub(super) fn import_qualified_texts(lang: &str, text: &str) -> SmallVec<[String; 2]> {
    if is_python_lang(lang) {
        python_import_qualified(text).into_iter().collect()
    } else if lang == "go" {
        go_import_qualified(text)
    } else {
        SmallVec::new()
    }
}

// ── Declared-type receiver aliases ──────────────────────────────────────────
//
// Some receivers are only recognisable by their declared type: a Go
// handler may name its `*http.Request` `r`, `req`, `httpReq` or anything
// else, its `http.ResponseWriter` `w` or `rw`, its `*http.Client` anything,
// and the flat suffix matchers cannot see the type.  While the CFG
// builder walks a function body it pushes one frame per function scope,
// mapping each formal parameter name to a canonical receiver prefix (or to
// `None` when the formal has an unrecognised type, so an inner closure's
// formal shadows an outer one of the same name).  `classify` /
// `classify_all` then also classify the text with its root identifier
// replaced by that prefix, so `req.Header.Get` additionally matches the
// `Request.Header.Get` rule.  The stack is empty outside CFG construction,
// which makes every other caller a no-op.
/// One function scope's formals: `(name, canonical receiver prefix)`.
pub(crate) type ReceiverAliasFrame = Vec<(String, Option<&'static str>)>;

thread_local! {
    static RECEIVER_ALIASES: std::cell::RefCell<Vec<ReceiverAliasFrame>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Pops the receiver-alias frame pushed by `push_receiver_aliases` when
/// dropped, so an early return or unwind inside the body walk cannot leak a
/// frame into the next function.
pub(crate) struct ReceiverAliasScope {
    pushed: bool,
}

#[cfg(test)]
impl ReceiverAliasScope {
    pub(super) fn was_pushed(&self) -> bool {
        self.pushed
    }
}

impl Drop for ReceiverAliasScope {
    fn drop(&mut self) {
        if self.pushed {
            RECEIVER_ALIASES.with(|s| {
                s.borrow_mut().pop();
            });
        }
    }
}

/// Enter a function scope whose formals are `frame` (`(name, prefix)`
/// pairs).  A frame without any typed formal is only pushed when an outer
/// scope is active, where it is still needed for shadowing.
pub(crate) fn push_receiver_aliases(frame: ReceiverAliasFrame) -> super::ReceiverAliasScope {
    RECEIVER_ALIASES.with(|s| {
        let mut s = s.borrow_mut();
        let has_alias = frame.iter().any(|(_, p)| p.is_some());
        if frame.is_empty() || (!has_alias && s.is_empty()) {
            return ReceiverAliasScope { pushed: false };
        }
        s.push(frame);
        ReceiverAliasScope { pushed: true }
    })
}

/// Drop every receiver-alias frame.  Called at the start and end of each
/// file's CFG build so state never crosses files on a worker thread.
pub(crate) fn clear_receiver_aliases() {
    RECEIVER_ALIASES.with(|s| s.borrow_mut().clear());
}

/// Receiver prefix of the innermost formal named `name`, when it has one
/// (`w` declared `http.ResponseWriter` → `HttpResponse`).  `None` outside
/// CFG construction, for a name no frame binds, and for an untyped formal.
pub(crate) fn receiver_alias_prefix(name: &str) -> Option<&'static str> {
    RECEIVER_ALIASES.with(|s| {
        s.borrow()
            .iter()
            .rev()
            .find_map(|frame| frame.iter().find(|(n, _)| n == name))
            .and_then(|(_, prefix)| *prefix)
    })
}

/// Rewrite the root identifier of a member-access text (`req.Header.Get`)
/// to the canonical prefix of the innermost formal that binds it
/// (`Request.Header.Get`).  Returns `None` when no frame is active, the text
/// has no `.` member access after a plain identifier root, or the binding
/// formal has no recognised type.  A chain a formatter broke before the
/// first `.` (`req\n    .match_info()`) has the same root, and a turbofish
/// on the first method (`req.param::<i64>`) is dropped: on a typed receiver
/// it picks the return type, not the method.
pub(super) fn aliased_receiver_text(text: &str) -> Option<String> {
    RECEIVER_ALIASES.with(|s| {
        let s = s.borrow();
        if s.is_empty() {
            return None;
        }
        let dot = text.find('.')?;
        let root = text[..dot].trim_end();
        if root.is_empty() || !root.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        // `root.field.rest`: a formal's field with a declared receiver type
        // (`ctx.Req.URL.Path` where `Req` is an `*http.Request` field).
        let field_end = text[dot + 1..].find('.').map(|i| dot + 1 + i);
        for frame in s.iter().rev() {
            if let Some(end) = field_end
                && let Some((_, Some(prefix))) = frame.iter().find(|(name, _)| name == &text[..end])
            {
                return Some(format!("{prefix}{}", &text[end..]));
            }
            if let Some((_, prefix)) = frame.iter().find(|(name, _)| name == root) {
                return prefix
                    .filter(|p| *p != root)
                    .map(|p| format!("{p}{}", without_method_turbofish(&text[dot..])));
            }
        }
        None
    })
}

/// `.method::<T>(..)` as `.method(..)`.  `member` starts at the `.` of the
/// first member access.  An unterminated group leaves the text as it is, and
/// so does a number or boolean `T` (`req.param::<i64>("id")`): the call then
/// classifies as before, since its value cannot carry a payload.
fn without_method_turbofish(member: &str) -> std::borrow::Cow<'_, str> {
    let name_end = member[1..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(member.len(), |i| i + 1);
    let Some(args) = member[name_end..].strip_prefix("::<") else {
        return std::borrow::Cow::Borrowed(member);
    };
    let bytes = args.as_bytes();
    let mut depth = 1u32;
    let mut end = 0;
    while end < bytes.len() && depth > 0 {
        match bytes[end] {
            b'<' => depth += 1,
            // `->` inside a `fn(..) -> T` argument is not a closer.
            b'>' if end == 0 || bytes[end - 1] != b'-' => depth -= 1,
            _ => {}
        }
        end += 1;
    }
    if depth > 0
        || matches!(
            crate::ssa::type_facts::rust_annotation_type_kind(&args[..end - 1]),
            Some(crate::ssa::type_facts::TypeKind::Int | crate::ssa::type_facts::TypeKind::Bool)
        )
    {
        return std::borrow::Cow::Borrowed(member);
    }
    std::borrow::Cow::Owned(format!("{}{}", &member[..name_end], &args[end..]))
}

/// Canonical receiver prefix for a Go formal parameter type
/// (`*http.Request` → `Request`, `*gin.Context` → `GinContext`).  Shared by
/// the CFG builder (label classification) and the auth extractor
/// (request-typed parameter evidence).
pub fn go_request_receiver_prefix(type_text: &str) -> Option<&'static str> {
    go::request_receiver_prefix(type_text)
}
