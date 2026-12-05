//! Buffer extent domain: the proven size of the object a pointer value
//! refers to, counted from the pointer to the end of the object.
//!
//! A size is a count of some unit: bytes, or elements of a named type
//! (`50 × twoIntsStruct`).  Keeping the unit lets two sizes of the same
//! record type be compared without knowing its layout.  Scalar types carry
//! the byte range the C standard and the common data models allow (`int`
//! is 2 to 8 bytes), so a comparison across units holds on every platform.
//!
//! [`ExtentFact`] is the lattice element stored per SSA value.  Bottom means
//! no object (an uninitialised or null pointer), Top means unknown.  A join
//! keeps the hull of the counts, so `count.lo` is the smallest capacity among
//! the definitions that reach a use and `count.hi` the largest.
//!
//! [`solve_extents`] runs the domain over an SSA body.  The language side
//! says what each definition does ([`ExtentTransfer`]); phis are joined
//! here.  Only the values a query depends on are visited, so the cost stays
//! proportional to the pointer chains asked about.

use super::IntervalFact;
use crate::ssa::ir::{SsaBody, SsaInst, SsaOp, SsaValue};
use crate::state::lattice::{AbstractDomain, Lattice};
use std::collections::HashMap;

/// What a size is counted in.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Unit {
    /// Bytes (`char`, `signed char`, `unsigned char` and the 8-bit types).
    Byte,
    /// Elements of the named type, spelled as in the source after
    /// [`Unit::of_type`] normalisation.
    Type(Box<str>),
}

impl Unit {
    /// Unit of a C or C++ type name.  Qualifiers and repeated whitespace are
    /// dropped; the character and 8-bit types are bytes.
    pub fn of_type(text: &str) -> Unit {
        let words: Vec<&str> = text
            .split_whitespace()
            .filter(|w| !matches!(*w, "const" | "volatile" | "restrict" | "__restrict"))
            .collect();
        let name = words.join(" ");
        let name = name.strip_prefix("std::").unwrap_or(&name);
        match name {
            "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" | "char8_t"
            | "std::byte" | "byte" => Unit::Byte,
            _ => Unit::Type(name.into()),
        }
    }

    /// Smallest and largest byte size of one unit, when the type is a scalar
    /// whose size the standard or the fixed-width typedefs pin down.
    pub fn byte_range(&self) -> Option<(i64, i64)> {
        let name = match self {
            Unit::Byte => return Some((1, 1)),
            Unit::Type(n) => &**n,
        };
        Some(match name {
            "int16_t" | "uint16_t" | "char16_t" => (2, 2),
            "int32_t" | "uint32_t" | "char32_t" | "float" => (4, 4),
            "int64_t"
            | "uint64_t"
            | "double"
            | "long long"
            | "unsigned long long"
            | "long long int"
            | "unsigned long long int" => (8, 8),
            "short" | "unsigned short" | "short int" | "unsigned short int" => (2, 8),
            "int" | "unsigned" | "unsigned int" | "signed" | "signed int" => (2, 8),
            "long" | "unsigned long" | "long int" | "unsigned long int" => (4, 8),
            "wchar_t" => (2, 4),
            "size_t" | "ssize_t" | "ptrdiff_t" | "intptr_t" | "uintptr_t" => (2, 8),
            _ => return None,
        })
    }

    fn exact_bytes(&self) -> Option<i64> {
        self.byte_range()
            .and_then(|(lo, hi)| (lo == hi).then_some(lo))
    }
}

/// A non-negative size: `count` units, with `count` a proven bounded
/// interval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Size {
    pub unit: Unit,
    pub count: IntervalFact,
}

impl Size {
    /// A size, or `None` when the count is not a proven non-negative
    /// interval.
    pub fn new(unit: Unit, count: IntervalFact) -> Option<Size> {
        match (count.lo, count.hi) {
            (Some(lo), Some(hi)) if 0 <= lo && lo <= hi => Some(Size { unit, count }),
            _ => None,
        }
    }

    pub fn exact(unit: Unit, n: i64) -> Option<Size> {
        Size::new(unit, IntervalFact::exact(n))
    }

    fn lo(&self) -> i64 {
        self.count.lo.unwrap_or(0)
    }

    fn hi(&self) -> i64 {
        self.count.hi.unwrap_or(i64::MAX)
    }

    /// The same size counted in bytes, when one unit has a fixed byte size.
    pub fn to_bytes(&self) -> Option<Size> {
        let b = self.unit.exact_bytes()?;
        Size::new(Unit::Byte, self.count.mul(&IntervalFact::exact(b)))
    }

    /// Hull of two sizes.  Different units join only when both convert to
    /// bytes exactly.
    fn hull(&self, other: &Size) -> Option<Size> {
        if self.unit == other.unit {
            return Size::new(self.unit.clone(), self.count.join(&other.count));
        }
        let (a, b) = (self.to_bytes()?, other.to_bytes()?);
        Size::new(Unit::Byte, a.count.join(&b.count))
    }

    /// Smallest byte count `n` units can have, and the largest.
    fn byte_bounds(unit: &Unit, n: i64) -> Option<(i128, i128)> {
        let (min, max) = unit.byte_range()?;
        Some((n as i128 * min as i128, n as i128 * max as i128))
    }

    /// True when the smallest value of `self` is larger than `n` units of
    /// `unit` on every platform.
    fn lo_exceeds(&self, unit: &Unit, n: i64) -> bool {
        if self.unit == *unit {
            return self.lo() > n;
        }
        match (
            Size::byte_bounds(&self.unit, self.lo()),
            Size::byte_bounds(unit, n),
        ) {
            (Some((need_min, _)), Some((_, cap_max))) => need_min > cap_max,
            _ => false,
        }
    }

    /// True when the largest value of `self` is at most `n` units of `unit`
    /// on every platform.
    fn hi_fits(&self, unit: &Unit, n: i64) -> bool {
        if self.unit == *unit {
            return self.hi() <= n;
        }
        match (
            Size::byte_bounds(&self.unit, self.hi()),
            Size::byte_bounds(unit, n),
        ) {
            (Some((_, need_max)), Some((cap_min, _))) => need_max <= cap_min,
            _ => false,
        }
    }
}

impl std::fmt::Display for Size {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = if self.lo() == self.hi() {
            self.lo().to_string()
        } else {
            format!("{} to {}", self.lo(), self.hi())
        };
        match &self.unit {
            Unit::Byte => write!(f, "{count} bytes"),
            Unit::Type(t) => write!(f, "{count} elements of {t}"),
        }
    }
}

/// Proven capacity of the object a pointer value refers to, from the pointer
/// to the end of the object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtentFact {
    /// No object: the pointer is uninitialised or null on every definition
    /// seen so far.
    Bottom,
    /// The hull of the capacities of the definitions that reach the value.
    Known(Size),
    /// Unknown capacity.
    Top,
}

impl ExtentFact {
    pub fn known(size: Option<Size>) -> Self {
        size.map_or(ExtentFact::Top, ExtentFact::Known)
    }

    /// True when some definition reaching the value has a proven capacity
    /// smaller than every value `need` can take.  With a constant `need`, a
    /// write of that size overflows on each path that brings that
    /// definition.
    pub fn some_definition_too_small(&self, need: &Size) -> bool {
        match self {
            ExtentFact::Known(cap) => need.lo_exceeds(&cap.unit, cap.lo()),
            _ => false,
        }
    }

    /// True when every definition reaching the value has a proven capacity of
    /// at least every value `need` can take.
    pub fn every_definition_holds(&self, need: &Size) -> bool {
        match self {
            ExtentFact::Known(cap) => need.hi_fits(&cap.unit, cap.lo()),
            _ => false,
        }
    }

    /// The smallest capacity among the reaching definitions.
    pub fn smallest(&self) -> Option<Size> {
        match self {
            ExtentFact::Known(cap) => Size::exact(cap.unit.clone(), cap.lo()),
            _ => None,
        }
    }
}

impl Lattice for ExtentFact {
    fn bot() -> Self {
        ExtentFact::Bottom
    }

    fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (ExtentFact::Bottom, x) | (x, ExtentFact::Bottom) => x.clone(),
            (ExtentFact::Known(a), ExtentFact::Known(b)) => ExtentFact::known(a.hull(b)),
            _ => ExtentFact::Top,
        }
    }

    fn leq(&self, other: &Self) -> bool {
        match (self, other) {
            (ExtentFact::Bottom, _) | (_, ExtentFact::Top) => true,
            (ExtentFact::Known(a), ExtentFact::Known(b)) => {
                a.unit == b.unit && a.count.leq(&b.count)
            }
            _ => false,
        }
    }
}

impl AbstractDomain for ExtentFact {
    fn top() -> Self {
        ExtentFact::Top
    }

    fn meet(&self, other: &Self) -> Self {
        match (self, other) {
            (ExtentFact::Bottom, _) | (_, ExtentFact::Bottom) => ExtentFact::Bottom,
            (ExtentFact::Top, x) | (x, ExtentFact::Top) => x.clone(),
            (ExtentFact::Known(a), ExtentFact::Known(b)) if a.unit == b.unit => {
                let m = a.count.meet(&b.count);
                if m.is_bottom() {
                    ExtentFact::Bottom
                } else {
                    ExtentFact::known(Size::new(a.unit.clone(), m))
                }
            }
            (x, _) => x.clone(),
        }
    }

    /// Any growth past the previous value goes to Top: capacities come from
    /// a finite set of seeds, so a chain that keeps growing is a loop the
    /// domain does not follow.
    fn widen(&self, other: &Self) -> Self {
        if other.leq(self) {
            self.clone()
        } else if matches!(self, ExtentFact::Bottom) {
            other.clone()
        } else {
            ExtentFact::Top
        }
    }
}

/// What one SSA definition does to the extent of the value it defines.
#[derive(Clone, Debug)]
pub enum ExtentTransfer {
    /// A fresh object, or no object (`Bottom`), or unknown (`Top`).
    Seed(ExtentFact),
    /// The same object as another value (a copy, a cast, an element store
    /// through the pointer).
    Copy(SsaValue),
}

/// Values visited per query before the solver gives up.
const MAX_VALUES: usize = 256;

/// Index of the instruction defining each SSA value of a body.
pub struct DefIndex<'a> {
    by_value: HashMap<SsaValue, &'a SsaInst>,
}

impl<'a> DefIndex<'a> {
    pub fn new(ssa: &'a SsaBody) -> Self {
        let mut by_value = HashMap::new();
        for block in &ssa.blocks {
            for inst in block.phis.iter().chain(&block.body) {
                by_value.insert(inst.value, inst);
            }
        }
        DefIndex { by_value }
    }

    pub fn get(&self, v: SsaValue) -> Option<&'a SsaInst> {
        self.by_value.get(&v).copied()
    }
}

/// Extent of each value in `roots`, solved over the definitions they depend
/// on.  `transfer` describes a non-phi definition.  A value whose chain is
/// longer than the solver follows, or that does not settle, is Top.
pub fn solve_extents(
    defs: &DefIndex<'_>,
    roots: &[SsaValue],
    mut transfer: impl FnMut(&SsaInst) -> ExtentTransfer,
) -> HashMap<SsaValue, ExtentFact> {
    enum Rule {
        Phi(Vec<SsaValue>),
        Copy(SsaValue),
        Seed(ExtentFact),
    }
    let mut rules: Vec<(SsaValue, Rule)> = Vec::new();
    let mut seen: HashMap<SsaValue, usize> = HashMap::new();
    let mut stack: Vec<SsaValue> = roots.to_vec();
    let mut truncated = false;
    while let Some(v) = stack.pop() {
        if seen.contains_key(&v) {
            continue;
        }
        if seen.len() >= MAX_VALUES {
            truncated = true;
            break;
        }
        let rule = match defs.get(v) {
            None => Rule::Seed(ExtentFact::Top),
            Some(inst) => match &inst.op {
                SsaOp::Phi(ops) => {
                    let ops: Vec<SsaValue> = ops.iter().map(|(_, o)| *o).collect();
                    stack.extend(ops.iter().copied());
                    Rule::Phi(ops)
                }
                _ => match transfer(inst) {
                    ExtentTransfer::Copy(src) => {
                        stack.push(src);
                        Rule::Copy(src)
                    }
                    ExtentTransfer::Seed(f) => Rule::Seed(f),
                },
            },
        };
        seen.insert(v, rules.len());
        rules.push((v, rule));
    }
    let mut facts: HashMap<SsaValue, ExtentFact> = HashMap::new();
    if truncated {
        for r in roots {
            facts.insert(*r, ExtentFact::Top);
        }
        return facts;
    }
    for (v, _) in &rules {
        facts.insert(*v, ExtentFact::Bottom);
    }
    let mut settled = false;
    for _ in 0..rules.len() + 64 {
        let mut changed = false;
        for (v, rule) in &rules {
            let new = match rule {
                Rule::Seed(f) => f.clone(),
                Rule::Copy(src) => facts.get(src).cloned().unwrap_or(ExtentFact::Top),
                Rule::Phi(ops) => ops.iter().fold(ExtentFact::Bottom, |acc, o| {
                    acc.join(facts.get(o).unwrap_or(&ExtentFact::Top))
                }),
            };
            // Plain join: copies and phis add no arithmetic, so each fact is
            // the hull of a subset of the seeds and the chain is finite.
            let old = &facts[v];
            let next = old.join(&new);
            if next != *old {
                facts.insert(*v, next);
                changed = true;
            }
        }
        if !changed {
            settled = true;
            break;
        }
    }
    if !settled {
        for f in facts.values_mut() {
            *f = ExtentFact::Top;
        }
    }
    facts
}

/// Where the first NUL element of a string buffer can be: from `lo` to
/// `hi` elements past the start, `hi` unbounded when nothing caps it.  The
/// position is the length `strlen` or `wcslen` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NulRange {
    pub lo: i64,
    pub hi: Option<i64>,
}

impl NulRange {
    pub const ANY: NulRange = NulRange { lo: 0, hi: None };

    pub fn exact(n: i64) -> Self {
        NulRange { lo: n, hi: Some(n) }
    }

    fn hull(self, other: NulRange) -> NulRange {
        NulRange {
            lo: self.lo.min(other.lo),
            hi: self.hi.zip(other.hi).map(|(a, b)| a.max(b)),
        }
    }

    /// The range after `add` more elements are appended; unbounded on
    /// overflow.
    pub fn plus(self, add: NulRange) -> NulRange {
        match self.lo.checked_add(add.lo) {
            Some(lo) => NulRange {
                lo,
                hi: self.hi.zip(add.hi).and_then(|(a, b)| a.checked_add(b)),
            },
            None => NulRange::ANY,
        }
    }
}

/// Value written by a single element store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    Nul,
    NonNul,
    Unknown,
}

/// String length of one buffer object at a program point.
///
/// Paths where the object holds contents nobody wrote (a fresh array or
/// allocation) carry no string; `range` covers the other paths and
/// `unwritten` says whether such a path exists.  A length read on an
/// unwritten path is undefined behaviour, so a check that some path
/// overflows may leave those paths out, while a proof that every path fits
/// must not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LengthFact {
    /// No path reaches the point.
    Unreached,
    Known {
        range: Option<NulRange>,
        unwritten: bool,
    },
    /// The object escaped to code the analysis does not follow, which may
    /// write it at any later point.
    Escaped,
}

impl LengthFact {
    /// Contents nobody wrote.
    pub fn fresh() -> Self {
        LengthFact::Known {
            range: None,
            unwritten: true,
        }
    }

    /// Written contents of unknown length.
    pub fn any() -> Self {
        LengthFact::set(NulRange::ANY)
    }

    pub fn set(range: NulRange) -> Self {
        LengthFact::Known {
            range: Some(range),
            unwritten: false,
        }
    }

    /// The bounded length on the written paths, and whether every path
    /// reaching the point wrote the object.
    pub fn bounded(&self) -> Option<(IntervalFact, bool)> {
        match self {
            LengthFact::Known {
                range: Some(NulRange { lo, hi: Some(hi) }),
                unwritten,
            } => Some((
                IntervalFact {
                    lo: Some(*lo),
                    hi: Some(*hi),
                },
                !unwritten,
            )),
            _ => None,
        }
    }

    /// Change the range of the written paths with `f`.  Unwritten paths
    /// keep no string, unless `unwritten_to` is the range the operation
    /// gives them.
    fn map(&self, f: impl Fn(NulRange) -> NulRange, unwritten_to: Option<NulRange>) -> Self {
        match self {
            LengthFact::Known { range, unwritten } => {
                let mut range = range.map(&f);
                let mut still = *unwritten;
                if *unwritten && let Some(u) = unwritten_to {
                    range = Some(range.map_or(u, |r| r.hull(u)));
                    still = false;
                }
                LengthFact::Known {
                    range,
                    unwritten: still,
                }
            }
            other => other.clone(),
        }
    }

    /// A store of `value` at element `j`.  The first NUL moves to `j` when
    /// a NUL lands before it, and may move past `j` when the NUL at `j` is
    /// overwritten.
    pub fn store(&self, j: i64, value: Stored) -> Self {
        let nul = |r: NulRange| NulRange {
            lo: r.lo.min(j),
            hi: Some(r.hi.map_or(j, |h| h.min(j))),
        };
        let non_nul = |r: NulRange| {
            if j < r.lo || r.hi.is_some_and(|h| j > h) {
                r
            } else {
                NulRange { lo: r.lo, hi: None }
            }
        };
        // Unwritten contents get a NUL at `j` at the latest.
        let at_most_j = NulRange { lo: 0, hi: Some(j) };
        match value {
            Stored::Nul => self.map(nul, Some(at_most_j)),
            Stored::NonNul => self.map(non_nul, None),
            Stored::Unknown => self.map(|r| nul(r).hull(non_nul(r)), None),
        }
    }

    /// `n` elements past the end are appended (`strcat`).  Unwritten
    /// contents stay without a string.
    pub fn append(&self, add: NulRange) -> Self {
        self.map(|r| r.plus(add), None)
    }

    pub fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (LengthFact::Unreached, x) | (x, LengthFact::Unreached) => x.clone(),
            (LengthFact::Escaped, _) | (_, LengthFact::Escaped) => LengthFact::Escaped,
            (
                LengthFact::Known {
                    range: a,
                    unwritten: ua,
                },
                LengthFact::Known {
                    range: b,
                    unwritten: ub,
                },
            ) => LengthFact::Known {
                range: match (a, b) {
                    (Some(a), Some(b)) => Some(a.hull(*b)),
                    (x, None) | (None, x) => *x,
                },
                unwritten: *ua || *ub,
            },
        }
    }

    /// Join for a loop head: a bound that keeps moving is dropped.
    pub fn widen(&self, next: &Self) -> Self {
        match (self, next) {
            (
                LengthFact::Known { range: Some(a), .. },
                LengthFact::Known {
                    range: Some(b),
                    unwritten,
                },
            ) => LengthFact::Known {
                range: Some(NulRange {
                    lo: if b.lo < a.lo { 0 } else { a.lo },
                    hi: match (a.hi, b.hi) {
                        (Some(x), Some(y)) if y <= x => Some(x),
                        _ => None,
                    },
                }),
                unwritten: *unwritten,
            },
            _ => next.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size(unit: Unit, n: i64) -> Size {
        Size::exact(unit, n).unwrap()
    }

    fn ty(name: &str) -> Unit {
        Unit::of_type(name)
    }

    #[test]
    fn units_normalise_character_types_to_bytes() {
        assert_eq!(ty("char"), Unit::Byte);
        assert_eq!(ty("const unsigned  char"), Unit::Byte);
        assert_eq!(ty("std::int64_t"), Unit::Type("int64_t".into()));
        assert_eq!(ty("struct pair"), Unit::Type("struct pair".into()));
    }

    #[test]
    fn same_unit_compares_counts() {
        let cap = ExtentFact::Known(size(ty("twoIntsStruct"), 50));
        assert!(cap.some_definition_too_small(&size(ty("twoIntsStruct"), 100)));
        assert!(!cap.some_definition_too_small(&size(ty("twoIntsStruct"), 50)));
        assert!(cap.every_definition_holds(&size(ty("twoIntsStruct"), 50)));
    }

    #[test]
    fn cross_unit_comparison_holds_on_every_data_model() {
        // 10 bytes against 10 ints: an int is at least 2 bytes.
        let cap = ExtentFact::Known(size(Unit::Byte, 10));
        assert!(cap.some_definition_too_small(&size(ty("int"), 10)));
        // 40 bytes against 10 ints: fits only where int is 4 bytes.
        let cap = ExtentFact::Known(size(Unit::Byte, 40));
        assert!(!cap.some_definition_too_small(&size(ty("int"), 10)));
        assert!(!cap.every_definition_holds(&size(ty("int"), 10)));
        // A record of unknown layout never compares with bytes.
        let cap = ExtentFact::Known(size(Unit::Byte, 1));
        assert!(!cap.some_definition_too_small(&size(ty("struct big"), 100)));
    }

    #[test]
    fn join_keeps_the_smallest_and_largest_definition() {
        let a = ExtentFact::Known(size(Unit::Byte, 50));
        let b = ExtentFact::Known(size(Unit::Byte, 100));
        let j = a.join(&b);
        assert!(j.some_definition_too_small(&size(Unit::Byte, 100)));
        assert!(!j.every_definition_holds(&size(Unit::Byte, 100)));
        assert_eq!(ExtentFact::Bottom.join(&b), b);
        assert_eq!(a.join(&ExtentFact::Top), ExtentFact::Top);
    }

    #[test]
    fn join_across_units_needs_exact_byte_sizes() {
        let ints = ExtentFact::Known(size(ty("int"), 10));
        let bytes = ExtentFact::Known(size(Unit::Byte, 40));
        assert_eq!(ints.join(&bytes), ExtentFact::Top);
        let longs = ExtentFact::Known(size(ty("int64_t"), 5));
        assert_eq!(
            longs.join(&bytes),
            ExtentFact::Known(
                Size::new(
                    Unit::Byte,
                    IntervalFact {
                        lo: Some(40),
                        hi: Some(40)
                    }
                )
                .unwrap()
            )
        );
    }

    #[test]
    fn bottom_and_top_make_no_claim() {
        let need = size(Unit::Byte, 1);
        assert!(!ExtentFact::Bottom.some_definition_too_small(&need));
        assert!(!ExtentFact::Top.some_definition_too_small(&need));
        assert!(!ExtentFact::Bottom.every_definition_holds(&need));
        assert!(!ExtentFact::Top.every_definition_holds(&need));
    }

    #[test]
    fn widen_goes_to_top_on_growth() {
        let a = ExtentFact::Known(size(Unit::Byte, 50));
        let b = ExtentFact::Known(
            Size::new(
                Unit::Byte,
                IntervalFact {
                    lo: Some(50),
                    hi: Some(60),
                },
            )
            .unwrap(),
        );
        assert_eq!(a.widen(&a), a);
        assert_eq!(a.widen(&b), ExtentFact::Top);
        assert_eq!(ExtentFact::Bottom.widen(&a), a);
    }

    #[test]
    fn fill_then_terminate_gives_an_exact_length() {
        // memset(p, 'A', 99) then p[99] = 0.
        let filled = LengthFact::set(NulRange { lo: 99, hi: None });
        let done = filled.store(99, Stored::Nul);
        assert_eq!(done.bounded(), Some((IntervalFact::exact(99), true)));
        // A NUL past an unbounded fill only caps it.
        let capped = LengthFact::any().store(31, Stored::Nul);
        assert_eq!(
            capped.bounded(),
            Some((
                IntervalFact {
                    lo: Some(0),
                    hi: Some(31)
                },
                true
            ))
        );
    }

    #[test]
    fn stores_below_the_length_or_on_the_nul_weaken_it() {
        let s = LengthFact::set(NulRange::exact(10));
        assert_eq!(s.store(3, Stored::NonNul), s);
        assert_eq!(s.store(12, Stored::Unknown), s);
        assert_eq!(s.store(10, Stored::NonNul).bounded(), None);
        assert_eq!(
            s.store(3, Stored::Unknown).bounded(),
            Some((
                IntervalFact {
                    lo: Some(3),
                    hi: Some(10)
                },
                true
            ))
        );
    }

    #[test]
    fn unwritten_paths_are_kept_apart() {
        let j = LengthFact::fresh().join(&LengthFact::set(NulRange::exact(99)));
        // Some path overflows at 99; no proof covers every path.
        assert_eq!(j.bounded(), Some((IntervalFact::exact(99), false)));
        assert_eq!(LengthFact::fresh().bounded(), None);
        assert_eq!(
            LengthFact::fresh().append(NulRange::exact(3)).bounded(),
            None
        );
        // A NUL store gives unwritten contents a bound.
        assert_eq!(
            LengthFact::fresh().store(0, Stored::Nul).bounded(),
            Some((IntervalFact::exact(0), true))
        );
        let esc = LengthFact::Escaped;
        assert_eq!(esc.join(&LengthFact::set(NulRange::exact(1))), esc);
        assert_eq!(esc.store(0, Stored::Nul), esc);
    }

    #[test]
    fn widening_drops_moving_bounds() {
        let a = LengthFact::set(NulRange::exact(3));
        let b = LengthFact::set(NulRange { lo: 3, hi: Some(6) });
        assert_eq!(a.widen(&b), LengthFact::set(NulRange { lo: 3, hi: None }));
        assert_eq!(a.widen(&a), a);
    }
}
