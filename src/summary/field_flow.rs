//! Object-field flows through accessor methods, and filter-forwarding
//! wrappers.
//!
//! A setter stores an argument into a field of its receiver
//! (`$this->email = $email`) and a getter reads that field back
//! (`return $this->email`).  When the two run in different functions, the
//! taint of the stored value has to live on the object between the calls,
//! per field: the object as a whole is not tainted, so its other getters
//! stay clean.  [`FieldFlowSummary`] records the facts a caller needs to
//! model that:
//!
//! * which parameter a setter stores into which receiver field;
//! * which receiver field a getter returns;
//! * whether the method returns its receiver (a fluent setter, so the next
//!   call of a chain runs on the same object);
//! * which field of which parameter object reaches a sink inside the body,
//!   through a getter call on that parameter.
//!
//! The caller keeps the taint of a stored field in a field cell of its
//! taint state keyed by the object's root SSA value
//! ([`crate::taint::ssa_transfer`] `accessor_field_key`), so the facts work
//! without a points-to analysis and inside summary probes.
//!
//! [`ForwardedFilter`] is the summary of a wrapper around PHP's
//! `filter_input` / `filter_var` whose filter id is the wrapper's own
//! parameter: what the call returns depends on the filter the caller names,
//! so the call site evaluates it.

use crate::labels::Cap;
use crate::summary::SinkSite;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

/// Accessor facts of one function.  See the module docs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FieldFlowSummary {
    /// `(param_index, field)`: the body stores the argument at
    /// `param_index`, unchanged, into the receiver's `field`.  Parameters
    /// whose declared type is a scalar (`int`, `float`, `bool`) are left
    /// out: the language converts or rejects any other value, so the field
    /// cannot hold attacker text.
    #[serde(default, skip_serializing_if = "SmallVec::is_empty")]
    pub param_to_self_field: SmallVec<[(u32, String); 1]>,
    /// The body returns the receiver's field, unchanged.  `None` for a
    /// declared scalar return type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_field_to_return: Option<String>,
    /// Every return of the body returns the receiver itself.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub returns_self: bool,
    /// Fields of parameter objects that reach a sink of the body through a
    /// getter call on the parameter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub param_field_to_sink: Vec<ParamFieldSink>,
}

/// One field of a parameter object reaching a sink.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamFieldSink {
    pub param: u32,
    pub field: String,
    /// Sink caps the field's taint reaches.
    pub caps: Cap,
    /// Sink locations, as in `SsaFuncSummary::param_to_sink`.
    #[serde(default, skip_serializing_if = "SmallVec::is_empty")]
    pub sites: SmallVec<[SinkSite; 1]>,
    /// Class the parameter is declared with (`save(User $user)`),
    /// last name segment only.  A call that reaches this function only by
    /// name, among other same-name functions, skips the entry when its
    /// argument was built from another class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param_class: Option<String>,
}

impl FieldFlowSummary {
    pub fn is_empty(&self) -> bool {
        self.param_to_self_field.is_empty()
            && self.self_field_to_return.is_none()
            && !self.returns_self
            && self.param_field_to_sink.is_empty()
    }

    /// [`Self::is_empty`] for the boxed field of `SsaFuncSummary` (serde's
    /// `skip_serializing_if` passes a reference to the field).
    #[allow(clippy::borrowed_box)]
    pub fn is_empty_boxed(this: &Box<Self>) -> bool {
        this.is_empty()
    }

    /// Union of two candidates' facts, for a call that may dispatch to
    /// either.  Stores and sinks are unioned (each is a possible runtime
    /// effect); the getter field and `returns_self` hold only when both
    /// candidates agree.
    pub fn merge(&mut self, other: &FieldFlowSummary) {
        for entry in &other.param_to_self_field {
            if !self.param_to_self_field.contains(entry) {
                self.param_to_self_field.push(entry.clone());
            }
        }
        if self.self_field_to_return != other.self_field_to_return {
            self.self_field_to_return = None;
        }
        self.returns_self &= other.returns_self;
        self.merge_sinks(&other.param_field_to_sink);
    }

    /// Union `sinks` into [`Self::param_field_to_sink`].  Entries of
    /// different declared parameter classes stay apart, so the call site
    /// can still tell the candidates apart.
    pub fn merge_sinks(&mut self, sinks: &[ParamFieldSink]) {
        for sink in sinks {
            match self.param_field_to_sink.iter_mut().find(|s| {
                s.param == sink.param && s.field == sink.field && s.param_class == sink.param_class
            }) {
                Some(existing) => {
                    existing.caps |= sink.caps;
                    for site in &sink.sites {
                        if !existing.sites.contains(site) {
                            existing.sites.push(site.clone());
                        }
                    }
                }
                None => self.param_field_to_sink.push(sink.clone()),
            }
        }
    }
}

/// A function that returns the result of PHP `filter_input` or `filter_var`
/// called with the function's own parameter as the filter id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedFilter {
    /// Parameter holding the filter id.
    pub filter_param: u32,
    /// `None` for `filter_input` (the call reads the request), `Some(i)` for
    /// `filter_var` on parameter `i`.
    pub value_param: Option<u32>,
}

/// What a PHP filter constant leaves of its input.  The CFG labels direct
/// `filter_input` / `filter_var` calls from it, and a call to a
/// [`ForwardedFilter`] wrapper takes the effect of the constant the caller
/// passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhpFilterEffect {
    /// A number, a boolean, an IP or a MAC address (or `false` / `null`).
    Scalar,
    /// HTML special characters encoded or removed: the special-chars
    /// sanitizers, `FILTER_SANITIZE_STRING` (strips tags, encodes quotes) and
    /// `FILTER_SANITIZE_EMAIL` (drops `<`, `>`, `"` and whitespace, keeps the
    /// `'` and `` ` `` that matter to SQL and the shell).
    HtmlEncoded,
    /// Percent-encoded.
    UrlEncoded,
    /// The text keeps characters that matter to some sink: the default
    /// `FILTER_DEFAULT` / `FILTER_UNSAFE_RAW`, the e-mail, URL, domain and
    /// regexp validators and `FILTER_SANITIZE_URL`, which keeps `<`, `>` and
    /// quotes.
    Raw,
}

impl PhpFilterEffect {
    /// Effect of the named `FILTER_*` constant; `None` for
    /// `FILTER_CALLBACK`, whose callback decides.
    pub fn of_constant(constant: &str) -> Option<Self> {
        Some(match constant {
            "FILTER_CALLBACK" => return None,
            "FILTER_VALIDATE_INT"
            | "FILTER_VALIDATE_FLOAT"
            | "FILTER_VALIDATE_BOOLEAN"
            | "FILTER_VALIDATE_BOOL"
            | "FILTER_VALIDATE_IP"
            | "FILTER_VALIDATE_MAC"
            | "FILTER_SANITIZE_NUMBER_INT"
            | "FILTER_SANITIZE_NUMBER_FLOAT" => Self::Scalar,
            "FILTER_SANITIZE_SPECIAL_CHARS"
            | "FILTER_SANITIZE_FULL_SPECIAL_CHARS"
            | "FILTER_SANITIZE_STRING"
            | "FILTER_SANITIZE_EMAIL" => Self::HtmlEncoded,
            "FILTER_SANITIZE_ENCODED" => Self::UrlEncoded,
            _ => Self::Raw,
        })
    }

    /// Caps the filter leaves on its input: the caps of a value that went
    /// through it.
    pub fn surviving_caps(self) -> Cap {
        match self {
            Self::Scalar => Cap::empty(),
            Self::HtmlEncoded => Cap::all() & !Cap::HTML_ESCAPE,
            Self::UrlEncoded => Cap::all() & !Cap::URL_ENCODE,
            Self::Raw => Cap::all(),
        }
    }

    /// 4-bit code stored per argument in `CallMeta::php_filter_args`;
    /// `0` means the argument is no `FILTER_*` constant.
    pub fn code(self) -> u32 {
        match self {
            Self::Scalar => 1,
            Self::HtmlEncoded => 2,
            Self::UrlEncoded => 3,
            Self::Raw => 4,
        }
    }

    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Scalar),
            2 => Some(Self::HtmlEncoded),
            3 => Some(Self::UrlEncoded),
            4 => Some(Self::Raw),
            _ => None,
        }
    }
}

/// Code in `CallMeta::php_filter_args` for a `FILTER_CALLBACK` argument.
pub const PHP_FILTER_CALLBACK_CODE: u32 = 5;

/// Arguments past this position are not recorded in
/// `CallMeta::php_filter_args`.
pub const PHP_FILTER_ARG_SLOTS: usize = 8;

/// Effect code of positional argument `pos` in a packed
/// `CallMeta::php_filter_args` word.
pub fn php_filter_arg_code(packed: u32, pos: usize) -> u32 {
    if pos >= PHP_FILTER_ARG_SLOTS {
        return 0;
    }
    (packed >> (pos * 4)) & 0xF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_agreeing_getter_and_unions_stores() {
        let mut a = FieldFlowSummary {
            param_to_self_field: smallvec::smallvec![(0, "email".to_string())],
            self_field_to_return: None,
            returns_self: true,
            param_field_to_sink: vec![],
        };
        let b = FieldFlowSummary {
            param_to_self_field: smallvec::smallvec![(0, "mail".to_string())],
            self_field_to_return: None,
            returns_self: false,
            param_field_to_sink: vec![],
        };
        a.merge(&b);
        assert_eq!(a.param_to_self_field.len(), 2);
        assert!(!a.returns_self);

        let mut g1 = FieldFlowSummary {
            self_field_to_return: Some("email".into()),
            ..Default::default()
        };
        g1.merge(&FieldFlowSummary {
            self_field_to_return: Some("email".into()),
            ..Default::default()
        });
        assert_eq!(g1.self_field_to_return.as_deref(), Some("email"));
        g1.merge(&FieldFlowSummary {
            self_field_to_return: Some("name".into()),
            ..Default::default()
        });
        assert_eq!(g1.self_field_to_return, None);
    }

    #[test]
    fn filter_codes_round_trip() {
        for e in [
            PhpFilterEffect::Scalar,
            PhpFilterEffect::HtmlEncoded,
            PhpFilterEffect::UrlEncoded,
            PhpFilterEffect::Raw,
        ] {
            assert_eq!(PhpFilterEffect::from_code(e.code()), Some(e));
        }
        let packed = (4 << 8) | 1;
        assert_eq!(php_filter_arg_code(packed, 0), 1);
        assert_eq!(php_filter_arg_code(packed, 2), 4);
        assert_eq!(php_filter_arg_code(packed, 9), 0);
    }
}
