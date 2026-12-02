use crate::cfg::*;

/// A branch condition that tests one variable against its "nothing was
/// produced" value: `if (f)`, `if (!f)`, `f == NULL`, `NULL != f`,
/// `f is None`, `$fh === false`, `fd < 0`, `err != nil`.
///
/// Recognised from the AST at CFG build (see
/// `conditions::extract_null_check`), so the resource passes never re-parse
/// condition text.  `null_on_true` names the branch on which `var` holds the
/// null / failure value: `true` when the condition holding means "null"
/// (`f == NULL`, `!f`, `fd < 0`), `false` when the condition failing does
/// (`if (f)`, `f != NULL`).  CFG `True` / `False` edges carry the value of
/// the whole condition, so [`NullCheck::null_edge`] maps straight onto them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NullCheck {
    pub var: String,
    pub null_on_true: bool,
}

impl NullCheck {
    /// The edge on which `var` is null (or the failure sentinel).
    pub fn null_edge(&self) -> EdgeKind {
        if self.null_on_true {
            EdgeKind::True
        } else {
            EdgeKind::False
        }
    }

    /// The edge on which `var` is non-null.  For a Go error companion
    /// (`err != nil`) this is the branch where the call failed.
    pub fn non_null_edge(&self) -> EdgeKind {
        if self.null_on_true {
            EdgeKind::False
        } else {
            EdgeKind::True
        }
    }
}

#[cfg(not(feature = "dynamic"))]
/// A C / C++ branch condition that compares two plain names for equality
/// (`out == buf`, `data != raw`), built by `conditions::extract_ptr_equality`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PtrEquality {
    pub left: String,
    pub right: String,
    /// `true` when the condition holding means the names are equal.
    pub equal_on_true: bool,
}

#[cfg(not(feature = "dynamic"))]
impl PtrEquality {
    /// The edge on which the two names hold the same value.
    pub fn equal_edge(&self) -> EdgeKind {
        if self.equal_on_true {
            EdgeKind::True
        } else {
            EdgeKind::False
        }
    }
}

/// Maximum number of identifiers to store from a condition expression.
pub(in crate::cfg) const MAX_COND_VARS: usize = 8;

pub(in crate::cfg) const MAX_CONDITION_TEXT_LEN: usize = 256;

/// Binary operator extracted from the AST.
///
/// Only set when the SSA assignment maps one-to-one to a single
/// binary expression. Left `None` for nested, compound, or boolean
/// expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    // Bitwise
    BitAnd,
    BitOr,
    BitXor,
    LeftShift,
    RightShift,
    // Comparison
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
}

impl BinOp {
    /// True for the six comparison operators (result is a boolean 0/1).
    pub fn is_comparison(self) -> bool {
        matches!(
            self,
            BinOp::Eq | BinOp::NotEq | BinOp::Lt | BinOp::LtEq | BinOp::Gt | BinOp::GtEq
        )
    }
}

/// A branch condition captured as a pure integer-arithmetic + comparison
/// expression tree at CFG-build time (where the real tree-sitter AST is
/// available, so operator precedence and parentheses are correct by
/// construction — no text re-parsing downstream).
///
/// Built only when *every* leaf is an integer literal or a plain identifier
/// and *every* interior node is an arithmetic / comparison / bitwise operator,
/// a unary `-`, or a parenthesis.  Any call, field access, string, container,
/// or compound-boolean (`&&` / `||`) subtree makes the builder return `None`
/// for the whole condition.  Identifiers are stored by name and resolved to
/// their constant SSA value at fold time
/// ([`crate::ssa::const_prop::fold_constant_branches`]); the actual numeric
/// evaluation is shared in [`CondArith::eval`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CondArith {
    /// Integer literal.
    Lit(i64),
    /// Identifier — resolved to a constant integer at fold time, else unknown.
    Var(String),
    /// Unary integer negation: `-x`.
    Neg(Box<CondArith>),
    /// Binary arithmetic / bitwise / comparison.
    Bin(BinOp, Box<CondArith>, Box<CondArith>),
}

/// Result of folding a [`CondArith`] against a constant environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CondVal {
    Int(i64),
    Bool(bool),
}

impl CondArith {
    /// Evaluate against a variable→constant-integer resolver.  Returns `None`
    /// the moment anything is non-constant or an operation is undefined
    /// (division/modulo by zero, arithmetic overflow, type mismatch), so a
    /// caller can only ever prune on a *definite* result.  All integer
    /// arithmetic is checked; overflow yields `None` rather than a wrapped
    /// value, which keeps the fold sound across the i32/i64 gap.
    pub fn eval(&self, resolve: &impl Fn(&str) -> Option<i64>) -> Option<CondVal> {
        match self {
            CondArith::Lit(n) => Some(CondVal::Int(*n)),
            CondArith::Var(name) => resolve(name).map(CondVal::Int),
            CondArith::Neg(inner) => match inner.eval(resolve)? {
                CondVal::Int(n) => n.checked_neg().map(CondVal::Int),
                CondVal::Bool(_) => None,
            },
            CondArith::Bin(op, l, r) => {
                let lhs = match l.eval(resolve)? {
                    CondVal::Int(n) => n,
                    CondVal::Bool(_) => return None,
                };
                let rhs = match r.eval(resolve)? {
                    CondVal::Int(n) => n,
                    CondVal::Bool(_) => return None,
                };
                let arith = |v: Option<i64>| v.map(CondVal::Int);
                match op {
                    BinOp::Add => arith(lhs.checked_add(rhs)),
                    BinOp::Sub => arith(lhs.checked_sub(rhs)),
                    BinOp::Mul => arith(lhs.checked_mul(rhs)),
                    // Java/Rust integer division and modulo both truncate
                    // toward zero; `checked_*` rejects div-by-zero and
                    // i64::MIN / -1 overflow.
                    BinOp::Div => arith(lhs.checked_div(rhs)),
                    BinOp::Mod => arith(lhs.checked_rem(rhs)),
                    BinOp::BitAnd => arith(Some(lhs & rhs)),
                    BinOp::BitOr => arith(Some(lhs | rhs)),
                    BinOp::BitXor => arith(Some(lhs ^ rhs)),
                    BinOp::LeftShift => u32::try_from(rhs)
                        .ok()
                        .and_then(|s| lhs.checked_shl(s))
                        .map(CondVal::Int),
                    BinOp::RightShift => u32::try_from(rhs)
                        .ok()
                        .and_then(|s| lhs.checked_shr(s))
                        .map(CondVal::Int),
                    BinOp::Eq => Some(CondVal::Bool(lhs == rhs)),
                    BinOp::NotEq => Some(CondVal::Bool(lhs != rhs)),
                    BinOp::Lt => Some(CondVal::Bool(lhs < rhs)),
                    BinOp::LtEq => Some(CondVal::Bool(lhs <= rhs)),
                    BinOp::Gt => Some(CondVal::Bool(lhs > rhs)),
                    BinOp::GtEq => Some(CondVal::Bool(lhs >= rhs)),
                }
            }
        }
    }

    /// Evaluate to a definite boolean, or `None`.  The top-level node must be a
    /// comparison (a bare integer is not a branch condition we fold).
    pub fn eval_bool(&self, resolve: &impl Fn(&str) -> Option<i64>) -> Option<bool> {
        match self.eval(resolve)? {
            CondVal::Bool(b) => Some(b),
            CondVal::Int(_) => None,
        }
    }

    /// Collect every identifier name referenced by the tree.
    pub fn collect_vars(&self, out: &mut Vec<String>) {
        match self {
            CondArith::Lit(_) => {}
            CondArith::Var(name) => {
                if !out.iter().any(|v| v == name) {
                    out.push(name.clone());
                }
            }
            CondArith::Neg(inner) => inner.collect_vars(out),
            CondArith::Bin(_, l, r) => {
                l.collect_vars(out);
                r.collect_vars(out);
            }
        }
    }
}

/// The call a condition header evaluates; see [`NodeInfo::cond_call`].
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CondCall {
    /// Callee text, spelled like `CallMeta::callee`.
    pub callee: String,
    /// Identifiers of each positional argument, like `CallMeta::arg_uses`.
    pub arg_uses: Vec<Vec<String>>,
}
