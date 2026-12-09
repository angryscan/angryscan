//! Sound mandatory literal prefix extraction from linear `Pattern IR` ASTs.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ir::Expr;

const MAX_LITERAL_PREFIXES: usize = 64;

/// Mandatory literal prefix extracted from a [`crate::LinearPattern`] AST.
///
/// Whenever [`crate::LinearPattern::required_literal_prefixes`] returns a non-empty vector,
/// every match of the pattern is guaranteed to start with at least one of these prefixes
/// (with strict ASCII `A-Z`/`a-z` case-folding when `ascii_case_insensitive` is `true`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiteralPrefix {
    /// Non-empty UTF-8 literal prefix text.
    pub text: String,
    /// Whether ASCII letters (`A-Z`/`a-z`) in `text` match case-insensitively.
    pub ascii_case_insensitive: bool,
}

#[derive(Clone)]
struct PrefixSet {
    prefixes: Vec<LiteralPrefix>,
    exact: bool,
}

impl PrefixSet {
    fn none() -> Self {
        Self {
            prefixes: Vec::new(),
            exact: false,
        }
    }

    fn exact_empty() -> Self {
        Self {
            prefixes: alloc::vec![LiteralPrefix {
                text: String::new(),
                ascii_case_insensitive: false,
            }],
            exact: true,
        }
    }
}

pub(crate) fn extract_required_literal_prefixes(expr: &Expr) -> Vec<LiteralPrefix> {
    let mut set = extract_prefixes(expr, false);
    if set.prefixes.is_empty() || set.prefixes.iter().any(|p| p.text.is_empty()) {
        return Vec::new();
    }
    sort_and_dedup_prefixes(&mut set.prefixes);
    if set.prefixes.len() > MAX_LITERAL_PREFIXES {
        return Vec::new();
    }
    set.prefixes
}

fn has_ascii_alpha(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_alphabetic())
}

fn sort_and_dedup_prefixes(prefixes: &mut Vec<LiteralPrefix>) {
    prefixes.sort();
    prefixes.dedup();
}

fn combine_pair(left: &LiteralPrefix, right: &LiteralPrefix) -> Option<LiteralPrefix> {
    let left_alpha = has_ascii_alpha(&left.text);
    let right_alpha = has_ascii_alpha(&right.text);

    let aci = if left.ascii_case_insensitive == right.ascii_case_insensitive {
        left.ascii_case_insensitive && (left_alpha || right_alpha)
    } else if !left_alpha {
        right.ascii_case_insensitive && right_alpha
    } else if !right_alpha {
        left.ascii_case_insensitive && left_alpha
    } else {
        return None;
    };

    let mut text = String::with_capacity(left.text.len() + right.text.len());
    text.push_str(&left.text);
    text.push_str(&right.text);
    Some(LiteralPrefix {
        text,
        ascii_case_insensitive: aci,
    })
}

fn concat_prefix_sets(acc: &PrefixSet, next: &PrefixSet) -> Option<PrefixSet> {
    let mut merged = Vec::new();
    let mut exact = acc.exact && next.exact;
    let mut expanded = Vec::with_capacity(next.prefixes.len());

    for left in &acc.prefixes {
        expanded.clear();
        let mut all_compatible = true;
        for right in &next.prefixes {
            if let Some(combined) = combine_pair(left, right) {
                expanded.push(combined);
            } else {
                all_compatible = false;
                exact = false;
                break;
            }
        }
        if all_compatible {
            merged.append(&mut expanded);
        } else {
            merged.push(left.clone());
        }

        if merged.len() > MAX_LITERAL_PREFIXES * 2 {
            sort_and_dedup_prefixes(&mut merged);
            if merged.len() > MAX_LITERAL_PREFIXES {
                return None;
            }
        }
    }

    sort_and_dedup_prefixes(&mut merged);
    if merged.len() > MAX_LITERAL_PREFIXES {
        return None;
    }

    Some(PrefixSet {
        prefixes: merged,
        exact,
    })
}

fn extract_prefixes(expr: &Expr, case_insensitive: bool) -> PrefixSet {
    match expr {
        Expr::Empty => PrefixSet::exact_empty(),
        Expr::Literal(ch) => {
            let mut text = String::new();
            text.push(*ch);
            PrefixSet {
                prefixes: alloc::vec![LiteralPrefix {
                    text,
                    ascii_case_insensitive: case_insensitive && ch.is_ascii_alphabetic(),
                }],
                exact: true,
            }
        }
        Expr::Dot | Expr::Shorthand(_) | Expr::Unicode { .. } | Expr::CharClass(_) => {
            PrefixSet::none()
        }
        Expr::Group {
            case_insensitive: inner_ci,
            inner,
        } => extract_prefixes(inner, case_insensitive || *inner_ci),
        Expr::Concat(items) => extract_concat_prefixes(items, case_insensitive),
        Expr::Alt(branches) => extract_alt_prefixes(branches, case_insensitive),
        Expr::Repeat { atom, min, max } => {
            extract_repeat_prefixes(atom, *min, *max, case_insensitive)
        }
    }
}

fn extract_concat_prefixes(items: &[Expr], case_insensitive: bool) -> PrefixSet {
    let mut acc = PrefixSet::exact_empty();
    for item in items {
        if !acc.exact {
            break;
        }
        let next = extract_prefixes(item, case_insensitive);
        if next.prefixes.is_empty() {
            acc.exact = false;
            break;
        }
        let acc_is_empty = acc.prefixes.len() == 1 && acc.prefixes[0].text.is_empty();
        if acc_is_empty {
            acc = next;
            continue;
        }
        let next_is_empty = next.prefixes.len() == 1 && next.prefixes[0].text.is_empty();
        if next_is_empty {
            acc.exact = acc.exact && next.exact;
            continue;
        }
        let Some(combined) = concat_prefix_sets(&acc, &next) else {
            acc.exact = false;
            break;
        };
        if combined.prefixes == acc.prefixes {
            acc.exact = false;
            break;
        }
        acc = combined;
    }
    acc
}

fn extract_alt_prefixes(branches: &[Expr], case_insensitive: bool) -> PrefixSet {
    if branches.is_empty() {
        return PrefixSet::none();
    }
    let mut all = Vec::new();
    let mut all_exact = true;
    for branch in branches {
        let b_set = extract_prefixes(branch, case_insensitive);
        if b_set.prefixes.is_empty() || b_set.prefixes.iter().any(|p| p.text.is_empty()) {
            return PrefixSet::none();
        }
        all_exact = all_exact && b_set.exact;
        all.extend(b_set.prefixes);
        if all.len() > MAX_LITERAL_PREFIXES * 2 {
            sort_and_dedup_prefixes(&mut all);
            if all.len() > MAX_LITERAL_PREFIXES {
                return PrefixSet::none();
            }
        }
    }
    sort_and_dedup_prefixes(&mut all);
    if all.len() > MAX_LITERAL_PREFIXES {
        return PrefixSet::none();
    }
    PrefixSet {
        prefixes: all,
        exact: all_exact,
    }
}

fn extract_repeat_prefixes(
    atom: &Expr,
    min: usize,
    max: usize,
    case_insensitive: bool,
) -> PrefixSet {
    if max == 0 || atom.max_bytes() == 0 {
        return PrefixSet::exact_empty();
    }
    if min == 0 {
        return PrefixSet::none();
    }
    let atom_set = extract_prefixes(atom, case_insensitive);
    if atom_set.prefixes.is_empty() || atom_set.prefixes.iter().any(|p| p.text.is_empty()) {
        return PrefixSet::none();
    }
    if !atom_set.exact {
        return PrefixSet {
            prefixes: atom_set.prefixes,
            exact: false,
        };
    }
    if atom_set.prefixes.len() == 1 {
        let single = &atom_set.prefixes[0];
        return PrefixSet {
            prefixes: alloc::vec![LiteralPrefix {
                text: single.text.repeat(min),
                ascii_case_insensitive: single.ascii_case_insensitive,
            }],
            exact: min == max,
        };
    }
    let mut acc = atom_set.clone();
    for _ in 1..min {
        if !acc.exact {
            break;
        }
        let Some(combined) = concat_prefix_sets(&acc, &atom_set) else {
            acc.exact = false;
            break;
        };
        acc = combined;
    }
    if min < max {
        acc.exact = false;
    }
    acc
}
