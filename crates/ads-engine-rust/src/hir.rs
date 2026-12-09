//! Direct AST translation from [`ads_pattern::Expr`] to [`regex_syntax::hir::Hir`]
//! preserving strict ASCII `(?i:...)` and `\d`/`\w`/`\s` semantics.

use ads_pattern::{CharClass, ClassItem, Expr, Shorthand, UnicodeProperty};
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, Dot, Hir, Repetition};

use crate::unicode_tables::{LETTER_RANGES, NUMBER_RANGES};

const CYRILLIC_RANGES: &[(u32, u32)] = &[
    (0x0400, 0x0484),
    (0x0487, 0x052F),
    (0x1C80, 0x1C8A),
    (0x1D2B, 0x1D2B),
    (0x1D78, 0x1D78),
    (0x2DE0, 0x2DFF),
    (0xA640, 0xA69F),
    (0xFE2E, 0xFE2F),
    (0x1E030, 0x1E06D),
    (0x1E08F, 0x1E08F),
];

/// Translates an [`ads_pattern::Expr`] AST directly into a [`regex_syntax::hir::Hir`]
/// without re-parsing regex text.
///
/// - `(?i:...)` expands only ASCII letters `A-Z`/`a-z` (no Kelvin `'k' <-> 'K'` folding).
/// - `\d`/`\w`/`\s` and negations use strict ASCII semantics matching `ads-pattern`.
/// - `.` translates to `[^\n]`.
/// - `\p{Cyrillic}`, `\p{L}`, `\p{N}` match `ads-pattern` scalar sets identically.
#[must_use]
pub fn expr_to_hir(expr: &Expr) -> Hir {
    translate_expr(expr, false)
}

fn translate_expr(expr: &Expr, case_insensitive: bool) -> Hir {
    match expr {
        Expr::Empty => Hir::empty(),
        Expr::Literal(ch) => {
            if case_insensitive && ch.is_ascii_alphabetic() {
                let flipped = flip_ascii_case(*ch);
                let cls = ClassUnicode::new([
                    ClassUnicodeRange::new(*ch, *ch),
                    ClassUnicodeRange::new(flipped, flipped),
                ]);
                Hir::class(Class::Unicode(cls))
            } else {
                let mut buf = [0u8; 4];
                let s = ch.encode_utf8(&mut buf);
                Hir::literal(s.as_bytes())
            }
        }
        Expr::Dot => Hir::dot(Dot::AnyCharExceptLF),
        Expr::Shorthand(shorthand) => Hir::class(Class::Unicode(shorthand_class(*shorthand))),
        Expr::Unicode { property, negated } => {
            Hir::class(Class::Unicode(unicode_property_class(*property, *negated)))
        }
        Expr::CharClass(class) => {
            Hir::class(Class::Unicode(char_class_unicode(class, case_insensitive)))
        }
        Expr::Concat(items) => {
            let subs = items
                .iter()
                .map(|item| translate_expr(item, case_insensitive))
                .collect();
            Hir::concat(subs)
        }
        Expr::Alt(branches) => {
            let subs = branches
                .iter()
                .map(|branch| translate_expr(branch, case_insensitive))
                .collect();
            Hir::alternation(subs)
        }
        Expr::Group {
            case_insensitive: inner_ci,
            inner,
        } => translate_expr(inner, case_insensitive || *inner_ci),
        Expr::Repeat { atom, min, max } => {
            if *max == 0 || atom.max_bytes() == 0 {
                return Hir::empty();
            }
            let sub = translate_expr(atom, case_insensitive);
            let min_u32 = u32::try_from(*min).unwrap_or(u32::MAX);
            let max_u32 = u32::try_from(*max).unwrap_or(u32::MAX);
            Hir::repetition(Repetition {
                min: min_u32,
                max: Some(max_u32),
                greedy: true,
                sub: Box::new(sub),
            })
        }
    }
}

const fn flip_ascii_case(ch: char) -> char {
    if ch.is_ascii_lowercase() {
        ch.to_ascii_uppercase()
    } else {
        ch.to_ascii_lowercase()
    }
}

fn shorthand_class(shorthand: Shorthand) -> ClassUnicode {
    let mut cls = match shorthand {
        Shorthand::Digit | Shorthand::NonDigit => {
            ClassUnicode::new([ClassUnicodeRange::new('0', '9')])
        }
        Shorthand::Word | Shorthand::NonWord => ClassUnicode::new([
            ClassUnicodeRange::new('0', '9'),
            ClassUnicodeRange::new('A', 'Z'),
            ClassUnicodeRange::new('_', '_'),
            ClassUnicodeRange::new('a', 'z'),
        ]),
        Shorthand::Space | Shorthand::NonSpace => ClassUnicode::new([
            ClassUnicodeRange::new('\t', '\r'),
            ClassUnicodeRange::new(' ', ' '),
        ]),
    };
    if matches!(
        shorthand,
        Shorthand::NonDigit | Shorthand::NonWord | Shorthand::NonSpace
    ) {
        cls.negate();
    }
    cls
}

fn class_from_u32_ranges(ranges: &[(u32, u32)]) -> ClassUnicode {
    let iter = ranges.iter().filter_map(|&(start, end)| {
        let s = char::from_u32(start)?;
        let e = char::from_u32(end)?;
        Some(ClassUnicodeRange::new(s, e))
    });
    ClassUnicode::new(iter)
}

fn unicode_property_class(property: UnicodeProperty, negated: bool) -> ClassUnicode {
    let mut cls = match property {
        UnicodeProperty::Cyrillic => class_from_u32_ranges(CYRILLIC_RANGES),
        UnicodeProperty::Letter => class_from_u32_ranges(LETTER_RANGES),
        UnicodeProperty::Number => class_from_u32_ranges(NUMBER_RANGES),
    };
    if negated {
        cls.negate();
    }
    cls
}

fn char_class_unicode(class: &CharClass, case_insensitive: bool) -> ClassUnicode {
    let mut cls = ClassUnicode::empty();
    for item in &class.items {
        match item {
            ClassItem::Char(ch) => {
                cls.push(ClassUnicodeRange::new(*ch, *ch));
                if case_insensitive && ch.is_ascii_alphabetic() {
                    let flipped = flip_ascii_case(*ch);
                    cls.push(ClassUnicodeRange::new(flipped, flipped));
                }
            }
            ClassItem::Range(start, end) => {
                cls.push(ClassUnicodeRange::new(*start, *end));
                if case_insensitive {
                    push_ascii_folded_range(&mut cls, *start, *end);
                }
            }
            ClassItem::Shorthand(shorthand) => {
                cls.union(&shorthand_class(*shorthand));
            }
            ClassItem::Unicode { property, negated } => {
                cls.union(&unicode_property_class(*property, *negated));
            }
        }
    }
    if class.negated {
        cls.negate();
    }
    cls
}

fn push_ascii_folded_range(cls: &mut ClassUnicode, start: char, end: char) {
    let s = start as u32;
    let e = end as u32;

    let upper_lo = s.max('A' as u32);
    let upper_hi = e.min('Z' as u32);
    if upper_lo <= upper_hi
        && let (Some(lo), Some(hi)) = (
            char::from_u32(upper_lo + 32),
            char::from_u32(upper_hi + 32),
        )
    {
        cls.push(ClassUnicodeRange::new(lo, hi));
    }

    let lower_lo = s.max('a' as u32);
    let lower_hi = e.min('z' as u32);
    if lower_lo <= lower_hi
        && let (Some(lo), Some(hi)) = (
            char::from_u32(lower_lo - 32),
            char::from_u32(lower_hi - 32),
        )
    {
        cls.push(ClassUnicodeRange::new(lo, hi));
    }
}
