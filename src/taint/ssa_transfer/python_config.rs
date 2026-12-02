//! Local ConfigParser values with exact option identity across branches.

use super::object_root::object_root;
use super::state::{SsaTaintState, push_origin_bounded, var_taint_leq};
use crate::cfg::{PythonConfigAccess, PythonConfigKey};
use crate::labels::Cap;
use crate::ssa::ir::{SsaBody, SsaValue};
use crate::taint::domain::VarTaint;
use smallvec::SmallVec;
use std::collections::BTreeMap;
use std::sync::Arc;

const DEFAULT_SECTION: &str = "DEFAULT";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ConfigOption {
    taint: VarTaint,
    may_interpolate: bool,
    must_exist: bool,
}

type Options = BTreeMap<PythonConfigKey, ConfigOption>;
pub(super) type ConfigOptions = BTreeMap<SsaValue, Options>;

fn empty_taint() -> VarTaint {
    VarTaint {
        caps: Cap::empty(),
        origins: SmallVec::new(),
        uses_summary: false,
    }
}

fn merge_taint(target: &mut VarTaint, source: &VarTaint) {
    target.caps |= source.caps;
    target.uses_summary |= source.uses_summary;
    for &origin in &source.origins {
        push_origin_bounded(&mut target.origins, origin);
    }
}

pub(super) fn join(
    left: Option<&Arc<ConfigOptions>>,
    right: Option<&Arc<ConfigOptions>>,
) -> Option<Arc<ConfigOptions>> {
    if left == right {
        return left.cloned();
    }
    let right = right.map(Arc::as_ref);
    let mut tables = left.map(Arc::as_ref).cloned().unwrap_or_default();
    for (object, options) in &mut tables {
        let other = right.and_then(|tables| tables.get(object));
        for (key, entry) in options {
            if let Some(theirs) = other.and_then(|options| options.get(key)) {
                merge_taint(&mut entry.taint, &theirs.taint);
                entry.may_interpolate |= theirs.may_interpolate;
                entry.must_exist &= theirs.must_exist;
            } else {
                entry.must_exist = false;
            }
        }
    }
    for (object, options) in right.into_iter().flatten() {
        let merged = tables.entry(*object).or_default();
        for (key, entry) in options {
            merged.entry(key.clone()).or_insert_with(|| {
                let mut optional = entry.clone();
                optional.must_exist = false;
                optional
            });
        }
    }
    Some(Arc::new(tables))
}

fn lookup<'a>(
    side: Option<&'a ConfigOptions>,
    object: &SsaValue,
    key: &PythonConfigKey,
) -> Option<&'a ConfigOption> {
    side?.get(object)?.get(key)
}

pub(super) fn leq(left: Option<&ConfigOptions>, right: Option<&ConfigOptions>) -> bool {
    left.into_iter().flatten().all(|(object, options)| {
        options.iter().all(|(key, entry)| {
            if let Some(other) = lookup(right, object, key) {
                var_taint_leq(&entry.taint, &other.taint)
                    && (!entry.may_interpolate || other.may_interpolate)
            } else {
                entry.taint.caps.is_empty() && !entry.may_interpolate
            }
        })
    }) && right.into_iter().flatten().all(|(object, options)| {
        options.iter().all(|(key, entry)| {
            !entry.must_exist || lookup(left, object, key).is_some_and(|old| old.must_exist)
        })
    })
}

fn read_entry(options: &Options, key: &PythonConfigKey, interpolate: bool) -> Option<VarTaint> {
    let mut value = empty_taint();
    let current = options.get(key);
    let default_key = PythonConfigKey {
        section: DEFAULT_SECTION.into(),
        option: key.option.clone(),
    };
    let default = (!current.is_some_and(|entry| entry.must_exist) && *key != default_key)
        .then(|| options.get(&default_key))
        .flatten();
    let mut may_interpolate = false;
    for entry in [current, default].into_iter().flatten() {
        merge_taint(&mut value, &entry.taint);
        may_interpolate |= entry.may_interpolate;
    }
    if interpolate && may_interpolate {
        // A template may reference other options in this section or its
        // defaults. Include those dependencies when the template is unresolved.
        for (other, entry) in options {
            if other.section == key.section || other.section.as_ref() == DEFAULT_SECTION {
                merge_taint(&mut value, &entry.taint);
            }
        }
    }
    (!value.caps.is_empty()).then_some(value)
}

pub(super) fn apply(
    access: &PythonConfigAccess,
    receiver: SsaValue,
    args: &[SmallVec<[SsaValue; 2]>],
    state: &mut SsaTaintState,
    ssa: &SsaBody,
) -> Option<VarTaint> {
    let object = object_root(ssa, receiver);
    match access {
        PythonConfigAccess::Get { key, interpolate } => read_entry(
            state.config_options.as_ref()?.get(&object)?,
            key,
            *interpolate,
        ),
        PythonConfigAccess::Set {
            key,
            may_interpolate,
        } => {
            let mut taint = empty_taint();
            for argument in args.get(2).into_iter().flatten() {
                if let Some(argument) = state.get(*argument) {
                    merge_taint(&mut taint, argument);
                }
            }
            Arc::make_mut(state.config_options.get_or_insert_with(Default::default))
                .entry(object)
                .or_default()
                .insert(
                    key.clone(),
                    ConfigOption {
                        taint,
                        may_interpolate: *may_interpolate,
                        must_exist: true,
                    },
                );
            None
        }
        _ => {
            let options = Arc::make_mut(state.config_options.as_mut()?).get_mut(&object)?;
            match access {
                PythonConfigAccess::RemoveOption(key) => {
                    options.remove(key);
                }
                PythonConfigAccess::RemoveSection(section)
                    if section.as_ref() != DEFAULT_SECTION =>
                {
                    options.retain(|key, _| &key.section != section);
                }
                PythonConfigAccess::Clear => {
                    options.retain(|key, _| key.section.as_ref() == DEFAULT_SECTION);
                }
                _ => {}
            }
            None
        }
    }
}
