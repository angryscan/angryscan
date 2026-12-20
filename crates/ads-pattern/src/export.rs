//! Multi-dialect pattern exporter (`RustRegex`, `Vectorscan`, `RE2`, `PCRE2`, `PostgreSQL`, `ClickHouse`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use serde::{Deserialize, Serialize};

use crate::boundary::BoundaryRule;
use crate::error::{Dialect, PatternError};
use crate::ir::{CharClass, ClassItem, Expr, Shorthand};
use crate::matcher::matches_char_class;

/// Pattern translated into a target regular-expression dialect together with boundary metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedPattern {
    /// Target regular-expression dialect.
    pub dialect: Dialect,
    /// Core pattern string without absorbing surrounding boundary delimiters.
    pub core_pattern: String,
    /// Structured left/right boundary specification checked outside the core regex.
    pub boundary: BoundaryRule,
    /// Upper bound on matched byte length (`1..=4096`).
    pub max_match_bytes: usize,
}

pub(crate) fn export_linear_expr(expr: &Expr, dialect: Dialect) -> Result<String, PatternError> {
    let mut out = String::new();
    write_expr(expr, dialect, false, &mut out)?;
    Ok(out)
}

fn write_expr(
    expr: &Expr,
    dialect: Dialect,
    case_insensitive: bool,
    out: &mut String,
) -> Result<(), PatternError> {
    match expr {
        Expr::Empty => {}
        Expr::Literal(ch) => {
            if case_insensitive && ch.is_ascii_alphabetic() {
                out.push('[');
                out.push(ch.to_ascii_uppercase());
                out.push(ch.to_ascii_lowercase());
                out.push(']');
            } else {
                write_escaped_literal(*ch, dialect, out);
            }
        }
        Expr::Dot => {
            if dialect == Dialect::PostgreSQL {
                out.push_str(r"[^\n]");
            } else {
                out.push('.');
            }
        }
        Expr::Shorthand(shorthand) => {
            out.push_str(expand_shorthand_standalone(*shorthand, dialect));
        }
        Expr::Unicode { property, negated } => {
            if matches!(dialect, Dialect::PostgreSQL | Dialect::Vectorscan) {
                let prefix = if *negated { "\\P" } else { "\\p" };
                return Err(PatternError::UnsupportedInDialect {
                    dialect,
                    feature: format!("{prefix}{{{}}}", property.canonical_name()),
                });
            }
            let prefix = if *negated { "\\P" } else { "\\p" };
            let _ = write!(out, "{prefix}{{{}}}", property.canonical_name());
        }
        Expr::CharClass(class) => write_char_class(class, dialect, case_insensitive, out)?,
        Expr::Concat(items) => {
            for item in items {
                if matches!(item, Expr::Alt(_)) {
                    out.push_str("(?:");
                    write_expr(item, dialect, case_insensitive, out)?;
                    out.push(')');
                } else {
                    write_expr(item, dialect, case_insensitive, out)?;
                }
            }
        }
        Expr::Alt(branches) => {
            for (idx, branch) in branches.iter().enumerate() {
                if idx > 0 {
                    out.push('|');
                }
                write_expr(branch, dialect, case_insensitive, out)?;
            }
        }
        Expr::Group {
            case_insensitive: inner_ci,
            inner,
        } => {
            out.push_str("(?:");
            write_expr(inner, dialect, case_insensitive || *inner_ci, out)?;
            out.push(')');
        }
        Expr::Repeat { atom, min, max } => {
            if *max == 0 || atom.max_bytes() == 0 {
                return Ok(());
            }

            let needs_group = matches!(
                atom.as_ref(),
                Expr::Concat(_) | Expr::Alt(_) | Expr::Repeat { .. }
            );
            if needs_group {
                out.push_str("(?:");
                write_expr(atom, dialect, case_insensitive, out)?;
                out.push(')');
            } else {
                write_expr(atom, dialect, case_insensitive, out)?;
            }

            if *min == 0 && *max == 1 {
                out.push('?');
            } else if *min == *max {
                let _ = write!(out, "{{{min}}}");
            } else {
                let _ = write!(out, "{{{min},{max}}}");
            }
        }
    }
    Ok(())
}

const fn expand_shorthand_standalone(shorthand: Shorthand, dialect: Dialect) -> &'static str {
    match shorthand {
        Shorthand::Digit => "[0-9]",
        Shorthand::NonDigit => "[^0-9]",
        Shorthand::Word => "[A-Za-z0-9_]",
        Shorthand::NonWord => "[^A-Za-z0-9_]",
        Shorthand::Space => match dialect {
            Dialect::PostgreSQL => r"[ \t\r\n\f\u000B]",
            _ => r"[ \t\r\n\f\x0B]",
        },
        Shorthand::NonSpace => match dialect {
            Dialect::PostgreSQL => r"[^ \t\r\n\f\u000B]",
            _ => r"[^ \t\r\n\f\x0B]",
        },
    }
}

fn write_char_class(
    class: &CharClass,
    dialect: Dialect,
    case_insensitive: bool,
    out: &mut String,
) -> Result<(), PatternError> {
    for item in &class.items {
        if let ClassItem::Unicode { property, negated } = item
            && matches!(dialect, Dialect::PostgreSQL | Dialect::Vectorscan)
        {
            let prefix = if *negated { "\\P" } else { "\\p" };
            return Err(PatternError::UnsupportedInDialect {
                dialect,
                feature: format!("{prefix}{{{}}}", property.canonical_name()),
            });
        }
    }

    let has_negated_shorthand = class.items.iter().any(|item| {
        matches!(
            item,
            ClassItem::Shorthand(Shorthand::NonDigit | Shorthand::NonWord | Shorthand::NonSpace)
        )
    });

    if !has_negated_shorthand {
        out.push('[');
        if class.negated {
            out.push('^');
        }
        for item in &class.items {
            write_class_item(item, dialect, case_insensitive, out);
        }
        out.push(']');
        return Ok(());
    }

    if class.negated {
        // Any negated class containing `\D`/`\W`/`\S` can only match a subset of ASCII characters.
        let matching_ascii: Vec<char> = (0u8..=127)
            .map(char::from)
            .filter(|&ch| matches_char_class(class, ch, case_insensitive))
            .collect();
        if matching_ascii.is_empty() {
            return Err(PatternError::SyntaxError {
                position: 0,
                message: String::from("unsatisfiable negated character class"),
            });
        }
        write_ascii_ranges(&matching_ascii, dialect, out);
        return Ok(());
    }

    if class.items.len() == 1
        && let Some(ClassItem::Shorthand(shorthand)) = class.items.first()
    {
        out.push_str(expand_shorthand_standalone(*shorthand, dialect));
        return Ok(());
    }

    let mut normal_items = Vec::new();
    let mut negated_shorthands = Vec::new();
    for item in &class.items {
        match item {
            ClassItem::Shorthand(
                s @ (Shorthand::NonDigit | Shorthand::NonWord | Shorthand::NonSpace),
            ) => negated_shorthands.push(*s),
            other => normal_items.push(other),
        }
    }

    out.push_str("(?:");
    let mut first_branch = true;
    if !normal_items.is_empty() {
        out.push('[');
        for item in normal_items {
            write_class_item(item, dialect, case_insensitive, out);
        }
        out.push(']');
        first_branch = false;
    }
    for shorthand in negated_shorthands {
        if !first_branch {
            out.push('|');
        }
        out.push_str(expand_shorthand_standalone(shorthand, dialect));
        first_branch = false;
    }
    out.push(')');
    Ok(())
}

fn write_class_item(item: &ClassItem, dialect: Dialect, case_insensitive: bool, out: &mut String) {
    match item {
        ClassItem::Char(ch) => {
            if case_insensitive && ch.is_ascii_alphabetic() {
                out.push(ch.to_ascii_uppercase());
                out.push(ch.to_ascii_lowercase());
            } else {
                write_escaped_class_char(*ch, dialect, out);
            }
        }
        ClassItem::Range(start, end) => {
            write_escaped_class_char(*start, dialect, out);
            out.push('-');
            write_escaped_class_char(*end, dialect, out);
            if case_insensitive {
                write_flipped_ascii_ranges(*start, *end, out);
            }
        }
        ClassItem::Shorthand(Shorthand::Digit) => out.push_str("0-9"),
        ClassItem::Shorthand(Shorthand::Word) => out.push_str("A-Za-z0-9_"),
        ClassItem::Shorthand(Shorthand::Space) => match dialect {
            Dialect::PostgreSQL => out.push_str(r" \t\r\n\f\u000B"),
            _ => out.push_str(r" \t\r\n\f\x0B"),
        },
        ClassItem::Shorthand(Shorthand::NonDigit | Shorthand::NonWord | Shorthand::NonSpace) => {}
        ClassItem::Unicode { property, negated } => {
            let prefix = if *negated { "\\P" } else { "\\p" };
            let _ = write!(out, "{prefix}{{{}}}", property.canonical_name());
        }
    }
}

fn write_flipped_ascii_ranges(start: char, end: char, out: &mut String) {
    let s = u32::from(start);
    let e = u32::from(end);

    let upper_lo = s.max(u32::from('A'));
    let upper_hi = e.min(u32::from('Z'));
    if upper_lo <= upper_hi {
        let flipped_lo = upper_lo + 32;
        let flipped_hi = upper_hi + 32;
        if !(flipped_lo >= s && flipped_hi <= e) {
            write_ascii_letter_range(flipped_lo, flipped_hi, out);
        }
    }

    let lower_lo = s.max(u32::from('a'));
    let lower_hi = e.min(u32::from('z'));
    if lower_lo <= lower_hi {
        let flipped_lo = lower_lo - 32;
        let flipped_hi = lower_hi - 32;
        if !(flipped_lo >= s && flipped_hi <= e) {
            write_ascii_letter_range(flipped_lo, flipped_hi, out);
        }
    }
}

fn write_ascii_letter_range(lo: u32, hi: u32, out: &mut String) {
    if let (Some(lo_ch), Some(hi_ch)) = (char::from_u32(lo), char::from_u32(hi)) {
        out.push(lo_ch);
        if hi > lo {
            if hi > lo + 1 {
                out.push('-');
            }
            out.push(hi_ch);
        }
    }
}

fn write_ascii_ranges(chars: &[char], dialect: Dialect, out: &mut String) {
    out.push('[');
    let mut idx = 0;
    while idx < chars.len() {
        let start = chars[idx];
        let mut end = start;
        while idx + 1 < chars.len() && u32::from(chars[idx + 1]) == u32::from(end) + 1 {
            idx += 1;
            end = chars[idx];
        }
        write_escaped_class_char(start, dialect, out);
        if u32::from(end) >= u32::from(start) + 2 {
            out.push('-');
            write_escaped_class_char(end, dialect, out);
        } else if end != start {
            write_escaped_class_char(end, dialect, out);
        }
        idx += 1;
    }
    out.push(']');
}

fn write_control_escape(code: u32, dialect: Dialect, out: &mut String) {
    if dialect == Dialect::PostgreSQL {
        let _ = write!(out, "\\u00{code:02X}");
    } else {
        let _ = write!(out, "\\x{code:02X}");
    }
}

fn write_escaped_literal(ch: char, dialect: Dialect, out: &mut String) {
    match ch {
        '\t' => out.push_str(r"\t"),
        '\n' => out.push_str(r"\n"),
        '\r' => out.push_str(r"\r"),
        '\x0C' => out.push_str(r"\f"),
        '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' => {
            out.push('\\');
            out.push(ch);
        }
        c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
            write_control_escape(c as u32, dialect, out);
        }
        c => out.push(c),
    }
}

fn write_escaped_class_char(ch: char, dialect: Dialect, out: &mut String) {
    match ch {
        '\t' => out.push_str(r"\t"),
        '\n' => out.push_str(r"\n"),
        '\r' => out.push_str(r"\r"),
        '\x0C' => out.push_str(r"\f"),
        '\\' | '[' | ']' | '^' | '-' => {
            out.push('\\');
            out.push(ch);
        }
        c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
            write_control_escape(c as u32, dialect, out);
        }
        c => out.push(c),
    }
}
