//! Local ConfigParser values with exact option identity across branches.

use super::object_root::object_root;
use super::state::{SsaTaintState, push_origin_bounded, var_taint_leq};
use crate::cfg::{PythonConfigAccess, PythonConfigInterpolation, PythonConfigKey};
use crate::labels::Cap;
use crate::ssa::ir::{SsaBody, SsaValue};
use crate::taint::domain::VarTaint;
use smallvec::SmallVec;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const DEFAULT_SECTION: &str = "DEFAULT";

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfigOption {
    taint: VarTaint,
    interpolation: PythonConfigInterpolation,
    must_exist: bool,
}

type Options = BTreeMap<PythonConfigKey, ConfigOption>;

/// Sections proven absent on every path. `otherwise_missing` represents
/// `clear()` without enumerating every section name that a later get can use.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct MissingSections {
    otherwise_missing: bool,
    exceptions: BTreeSet<Box<str>>,
}

impl MissingSections {
    fn contains(&self, section: &str) -> bool {
        self.otherwise_missing != self.exceptions.contains(section)
    }

    fn update(&mut self, section: &str, missing: bool) {
        if missing == self.otherwise_missing {
            self.exceptions.remove(section);
        } else {
            self.exceptions.insert(section.into());
        }
    }

    fn join(&self, other: &Self) -> Self {
        let otherwise_missing = self.otherwise_missing && other.otherwise_missing;
        let exceptions = self
            .exceptions
            .union(&other.exceptions)
            .filter(|name| (self.contains(name) && other.contains(name)) != otherwise_missing)
            .cloned()
            .collect();
        Self {
            otherwise_missing,
            exceptions,
        }
    }

    fn leq(&self, other: &Self) -> bool {
        (!other.otherwise_missing || self.otherwise_missing)
            && self
                .exceptions
                .union(&other.exceptions)
                .all(|name| !other.contains(name) || self.contains(name))
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(super) struct ConfigObject {
    options: Options,
    missing_sections: MissingSections,
}

pub(super) type ConfigOptions = BTreeMap<SsaValue, ConfigObject>;

fn empty_taint() -> VarTaint {
    VarTaint {
        caps: Cap::empty(),
        origins: SmallVec::new(),
        uses_summary: false,
    }
}

pub(super) fn merge_taint(target: &mut VarTaint, source: &VarTaint) {
    target.caps |= source.caps;
    target.uses_summary |= source.uses_summary;
    for &origin in &source.origins {
        push_origin_bounded(&mut target.origins, origin);
    }
}

fn join_interpolation(left: &mut PythonConfigInterpolation, right: &PythonConfigInterpolation) {
    match (left, right) {
        (
            PythonConfigInterpolation::References(left),
            PythonConfigInterpolation::References(right),
        ) => {
            left.extend(right.iter().cloned());
        }
        (left, PythonConfigInterpolation::Unknown) => *left = PythonConfigInterpolation::Unknown,
        (PythonConfigInterpolation::Unknown, _) => {}
    }
}

fn interpolation_leq(left: &PythonConfigInterpolation, right: &PythonConfigInterpolation) -> bool {
    match (left, right) {
        (_, PythonConfigInterpolation::Unknown) => true,
        (PythonConfigInterpolation::Unknown, _) => false,
        (
            PythonConfigInterpolation::References(left),
            PythonConfigInterpolation::References(right),
        ) => left.is_subset(right),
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
    for (object, table) in &mut tables {
        let other = right.and_then(|tables| tables.get(object));
        table.missing_sections = other.map_or_else(MissingSections::default, |other| {
            table.missing_sections.join(&other.missing_sections)
        });
        for (key, entry) in &mut table.options {
            if let Some(theirs) = other.and_then(|table| table.options.get(key)) {
                merge_taint(&mut entry.taint, &theirs.taint);
                join_interpolation(&mut entry.interpolation, &theirs.interpolation);
                entry.must_exist &= theirs.must_exist;
            } else {
                entry.must_exist = false;
            }
        }
    }
    for (object, table) in right.into_iter().flatten() {
        let merged = &mut tables.entry(*object).or_default().options;
        for (key, entry) in &table.options {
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
    side?.get(object)?.options.get(key)
}

pub(super) fn leq(left: Option<&ConfigOptions>, right: Option<&ConfigOptions>) -> bool {
    left.into_iter().flatten().all(|(object, table)| {
        table.options.iter().all(|(key, entry)| {
            if let Some(other) = lookup(right, object, key) {
                var_taint_leq(&entry.taint, &other.taint)
                    && interpolation_leq(&entry.interpolation, &other.interpolation)
            } else {
                entry.taint.caps.is_empty()
                    && matches!(&entry.interpolation, PythonConfigInterpolation::References(keys) if keys.is_empty())
            }
        })
    }) && right.into_iter().flatten().all(|(object, table)| {
        let left_table = left.and_then(|tables| tables.get(object));
        let no_missing_sections = MissingSections::default();
        let left_missing = left_table.map_or(&no_missing_sections, |table| &table.missing_sections);
        left_missing.leq(&table.missing_sections) && table.options.iter().all(|(key, entry)| {
            !entry.must_exist || lookup(left, object, key).is_some_and(|old| old.must_exist)
        })
    })
}

fn selected<'a>(
    options: &'a Options,
    key: &PythonConfigKey,
) -> impl Iterator<Item = &'a ConfigOption> {
    let current = options.get(key);
    let default = (!current.is_some_and(|entry| entry.must_exist)
        && key.section.as_ref() != DEFAULT_SECTION)
        .then(|| {
            options.get(&PythonConfigKey {
                section: DEFAULT_SECTION.into(),
                option: key.option.clone(),
            })
        })
        .flatten();
    [current, default].into_iter().flatten()
}

fn read_entry(table: &ConfigObject, key: &PythonConfigKey, interpolate: bool) -> Option<VarTaint> {
    if key.section.as_ref() != DEFAULT_SECTION && table.missing_sections.contains(&key.section) {
        return None;
    }
    let options = &table.options;
    let mut value = empty_taint();
    let mut pending = SmallVec::<[PythonConfigKey; 4]>::new();
    let mut seen = BTreeSet::new();
    let mut collect = |key: &PythonConfigKey, pending: &mut SmallVec<[PythonConfigKey; 4]>| {
        for entry in selected(options, key) {
            merge_taint(&mut value, &entry.taint);
            if !interpolate {
                continue;
            }
            match &entry.interpolation {
                PythonConfigInterpolation::References(references) => {
                    pending.extend(references.iter().map(|option| PythonConfigKey {
                        section: key.section.clone(),
                        option: option.clone(),
                    }));
                }
                PythonConfigInterpolation::Unknown => return false,
            }
        }
        true
    };
    let mut precise = collect(key, &mut pending);
    while precise {
        let Some(reference) = pending.pop() else {
            break;
        };
        if reference != *key && seen.insert(reference.clone()) {
            precise = collect(&reference, &mut pending);
        }
    }
    if !precise {
        // An unknown template may reference any visible option. A local
        // option that must exist shadows its default during substitution.
        for other in options.keys() {
            if other.section == key.section || other.section.as_ref() == DEFAULT_SECTION {
                let visible = PythonConfigKey {
                    section: key.section.clone(),
                    option: other.option.clone(),
                };
                for entry in selected(options, &visible) {
                    merge_taint(&mut value, &entry.taint);
                }
            }
        }
    }
    (!value.caps.is_empty()).then_some(value)
}

pub(super) fn forget_section_absence(
    receiver: Option<SsaValue>,
    args: &[SmallVec<[SsaValue; 2]>],
    state: &mut SsaTaintState,
    ssa: &SsaBody,
) {
    let Some(tables) = state.config_options.as_mut() else {
        return;
    };
    let no_missing = MissingSections::default();
    for value in receiver.into_iter().chain(args.iter().flatten().copied()) {
        let object = object_root(ssa, value);
        if tables
            .get(&object)
            .is_some_and(|table| table.missing_sections != no_missing)
        {
            Arc::make_mut(tables)
                .get_mut(&object)
                .unwrap()
                .missing_sections = no_missing.clone();
        }
    }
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
        PythonConfigAccess::Set { key, interpolation } => {
            let mut taint = empty_taint();
            for argument in args.get(2).into_iter().flatten() {
                if let Some(argument) = state.get(*argument) {
                    merge_taint(&mut taint, argument);
                }
            }
            Arc::make_mut(state.config_options.get_or_insert_with(Default::default))
                .entry(object)
                .or_default()
                .options
                .insert(
                    key.clone(),
                    ConfigOption {
                        taint,
                        interpolation: interpolation.clone(),
                        must_exist: true,
                    },
                );
            None
        }
        _ => {
            let table = Arc::make_mut(state.config_options.as_mut()?).get_mut(&object)?;
            match access {
                PythonConfigAccess::AddSection(section) => {
                    table.missing_sections.update(section, false);
                }
                PythonConfigAccess::RemoveOption(key) => {
                    table.options.remove(key);
                }
                PythonConfigAccess::RemoveSection(section)
                    if section.as_ref() != DEFAULT_SECTION =>
                {
                    table.options.retain(|key, _| &key.section != section);
                    table.missing_sections.update(section, true);
                }
                PythonConfigAccess::Clear => {
                    table
                        .options
                        .retain(|key, _| key.section.as_ref() == DEFAULT_SECTION);
                    table.missing_sections = MissingSections {
                        otherwise_missing: true,
                        exceptions: BTreeSet::new(),
                    };
                }
                _ => {}
            }
            None
        }
    }
}
