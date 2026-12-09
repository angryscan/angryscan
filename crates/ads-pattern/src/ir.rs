//! Linear `Pattern IR` AST, parser, static `max_match_bytes` analyzer, and `PatternSpec`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::boundary::BoundaryRule;
use crate::error::{Dialect, MAX_MATCH_BYTES, PatternError};
use crate::export::{ExportedPattern, export_linear_expr};
use crate::matcher::{CompiledNfa, MatchSpan};

/// Built-in shorthand character class with strict ASCII semantics by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shorthand {
    /// `\d` -> `[0-9]` (`max_bytes = 1`).
    Digit,
    /// `\D` -> `[^0-9]` (`max_bytes = 4`).
    NonDigit,
    /// `\w` -> `[A-Za-z0-9_]` (`max_bytes = 1`).
    Word,
    /// `\W` -> `[^A-Za-z0-9_]` (`max_bytes = 4`).
    NonWord,
    /// `\s` -> `[ \t\r\n\f\v]` (`max_bytes = 1`).
    Space,
    /// `\S` -> `[^ \t\r\n\f\v]` (`max_bytes = 4`).
    NonSpace,
}

impl Shorthand {
    pub(crate) const fn max_bytes(self) -> usize {
        match self {
            Self::Digit | Self::Word | Self::Space => 1,
            Self::NonDigit | Self::NonWord | Self::NonSpace => 4,
        }
    }
}

/// Supported Unicode character property classes in linear `Pattern IR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnicodeProperty {
    /// `\p{Cyrillic}`
    Cyrillic,
    /// `\p{L}`
    Letter,
    /// `\p{N}`
    Number,
}

impl UnicodeProperty {
    pub(crate) const fn canonical_name(self) -> &'static str {
        match self {
            Self::Cyrillic => "Cyrillic",
            Self::Letter => "L",
            Self::Number => "N",
        }
    }
}

/// Element inside a bracketed character class `[...]` or `[^...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClassItem {
    Char(char),
    Range(char, char),
    Shorthand(Shorthand),
    Unicode {
        property: UnicodeProperty,
        negated: bool,
    },
}

impl ClassItem {
    pub(crate) const fn max_bytes(&self) -> usize {
        match self {
            Self::Char(ch) => ch.len_utf8(),
            Self::Range(_, end) => end.len_utf8(),
            Self::Shorthand(shorthand) => shorthand.max_bytes(),
            Self::Unicode { .. } => 4,
        }
    }
}

/// Bracketed character class `[...]` or `[^...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CharClass {
    pub(crate) negated: bool,
    pub(crate) items: Vec<ClassItem>,
}

impl CharClass {
    pub(crate) fn max_bytes(&self) -> usize {
        if self.negated {
            return 4;
        }
        self.items
            .iter()
            .map(ClassItem::max_bytes)
            .max()
            .unwrap_or(0)
    }
}

/// Abstract syntax tree for linear `Pattern IR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expr {
    Empty,
    Literal(char),
    Dot,
    Shorthand(Shorthand),
    Unicode {
        property: UnicodeProperty,
        negated: bool,
    },
    CharClass(CharClass),
    Concat(Vec<Expr>),
    Alt(Vec<Expr>),
    Group {
        case_insensitive: bool,
        inner: Box<Expr>,
    },
    Repeat {
        atom: Box<Expr>,
        min: usize,
        max: usize,
    },
}

impl Expr {
    pub(crate) fn max_bytes(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Literal(ch) => ch.len_utf8(),
            Self::Dot | Self::Unicode { .. } => 4,
            Self::Shorthand(shorthand) => shorthand.max_bytes(),
            Self::CharClass(class) => class.max_bytes(),
            Self::Concat(items) => items
                .iter()
                .fold(0usize, |acc, item| acc.saturating_add(item.max_bytes())),
            Self::Alt(branches) => branches.iter().map(Self::max_bytes).max().unwrap_or(0),
            Self::Group { inner, .. } => inner.max_bytes(),
            Self::Repeat { atom, max, .. } => atom.max_bytes().saturating_mul(*max),
        }
    }
}

/// Parsed, validated, and compiled linear-time pattern (`max_match_bytes <= 4096`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinearPattern {
    raw: String,
    expr: Expr,
    max_match_bytes: usize,
    nfa: CompiledNfa,
}

impl LinearPattern {
    /// Parses a linear `Pattern IR` expression, computes `max_match_bytes`, and compiles its NFA.
    pub fn parse(pattern: &str) -> Result<Self, PatternError> {
        if pattern.is_empty() {
            return Err(PatternError::SyntaxError {
                position: 0,
                message: String::from("pattern cannot be empty"),
            });
        }

        let mut parser = Parser::new(pattern);
        let expr = parser.parse_pattern()?;
        let computed = expr.max_bytes();
        if computed == 0 || computed > MAX_MATCH_BYTES {
            return Err(PatternError::MaxMatchBytesExceeded {
                computed_or_declared: computed,
                limit: MAX_MATCH_BYTES,
            });
        }

        let nfa = CompiledNfa::compile(&expr)?;
        Ok(Self {
            raw: String::from(pattern),
            expr,
            max_match_bytes: computed,
            nfa,
        })
    }

    /// Returns the original `Pattern IR` source string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the statically computed upper bound on matched bytes (`1..=4096`).
    #[must_use]
    pub const fn max_match_bytes(&self) -> usize {
        self.max_match_bytes
    }

    /// Returns `true` if the entire `input` from byte `0` to `input.len()` matches this pattern.
    #[must_use]
    pub fn is_anchored_match(&self, input: &str) -> bool {
        if input.len() > self.max_match_bytes {
            return false;
        }
        self.nfa.is_anchored_match(input)
    }

    /// Returns sorted unique end byte offsets for all matches starting at UTF-8 boundary `start`.
    #[must_use]
    pub fn find_matches_from(&self, input: &str, start: usize) -> Vec<usize> {
        self.nfa.find_matches_from(input, start)
    }

    /// Finds all valid matches (including overlapping and adjacent spans) sorted by `(start ASC, end ASC)`.
    #[must_use]
    pub fn find_overlapping_matches(&self, input: &str) -> Vec<MatchSpan> {
        self.nfa.find_overlapping_matches(input)
    }

    /// Exports this linear pattern and `boundary` to the target regular-expression `dialect`.
    pub fn export(
        &self,
        dialect: Dialect,
        boundary: BoundaryRule,
    ) -> Result<ExportedPattern, PatternError> {
        let core_pattern = export_linear_expr(&self.expr, dialect)?;
        Ok(ExportedPattern {
            dialect,
            core_pattern,
            boundary,
            max_match_bytes: self.max_match_bytes,
        })
    }
}

/// Detector pattern specification supporting both linear `Pattern IR` and capability-gated `PCRE2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternSpec {
    /// Linear-time pattern with deterministic L0 matcher and multi-dialect export.
    Linear(LinearPattern),
    /// Non-linear `PCRE2` pattern requiring `"pcre2"` host capability and explicit `max_match_bytes`.
    Pcre2 {
        /// Raw `PCRE2` pattern string.
        raw_pattern: String,
        /// Declared upper bound on matched bytes (`1..=4096`).
        max_match_bytes: usize,
    },
}

impl PatternSpec {
    /// Parses a detector pattern according to `capabilities_required` and optional `max_match_bytes`.
    pub fn parse<S: AsRef<str>>(
        pattern: &str,
        capabilities_required: &[S],
        max_match_bytes: Option<usize>,
    ) -> Result<Self, PatternError> {
        let requires_pcre2 = capabilities_required
            .iter()
            .any(|cap| cap.as_ref() == "pcre2");

        if requires_pcre2 {
            if pattern.is_empty() {
                return Err(PatternError::SyntaxError {
                    position: 0,
                    message: String::from("pattern cannot be empty"),
                });
            }
            let declared = max_match_bytes.ok_or(PatternError::MissingMaxMatchBytes)?;
            if declared == 0 || declared > MAX_MATCH_BYTES {
                return Err(PatternError::MaxMatchBytesExceeded {
                    computed_or_declared: declared,
                    limit: MAX_MATCH_BYTES,
                });
            }
            return Ok(Self::Pcre2 {
                raw_pattern: String::from(pattern),
                max_match_bytes: declared,
            });
        }

        let linear = LinearPattern::parse(pattern)?;
        if let Some(declared) = max_match_bytes {
            if declared == 0 || declared > MAX_MATCH_BYTES {
                return Err(PatternError::MaxMatchBytesExceeded {
                    computed_or_declared: declared,
                    limit: MAX_MATCH_BYTES,
                });
            }
            if linear.max_match_bytes() > declared {
                return Err(PatternError::MaxMatchBytesExceeded {
                    computed_or_declared: linear.max_match_bytes(),
                    limit: declared,
                });
            }
        }
        Ok(Self::Linear(linear))
    }

    /// Returns the original pattern string.
    #[must_use]
    pub fn raw_pattern(&self) -> &str {
        match self {
            Self::Linear(linear) => linear.as_str(),
            Self::Pcre2 { raw_pattern, .. } => raw_pattern,
        }
    }

    /// Returns the computed or declared upper bound on matched bytes (`1..=4096`).
    #[must_use]
    pub const fn max_match_bytes(&self) -> usize {
        match self {
            Self::Linear(linear) => linear.max_match_bytes(),
            Self::Pcre2 {
                max_match_bytes, ..
            } => *max_match_bytes,
        }
    }

    /// Returns `true` if this specification requires the `pcre2` capability.
    #[must_use]
    pub const fn is_pcre2(&self) -> bool {
        matches!(self, Self::Pcre2 { .. })
    }

    /// Returns the inner [`LinearPattern`] if this specification is linear.
    #[must_use]
    pub const fn as_linear(&self) -> Option<&LinearPattern> {
        match self {
            Self::Linear(linear) => Some(linear),
            Self::Pcre2 { .. } => None,
        }
    }

    /// Exports this specification to `dialect`, rejecting linear dialects for `Pcre2` patterns.
    pub fn export(
        &self,
        dialect: Dialect,
        boundary: BoundaryRule,
    ) -> Result<ExportedPattern, PatternError> {
        match self {
            Self::Linear(linear) => linear.export(dialect, boundary),
            Self::Pcre2 {
                raw_pattern,
                max_match_bytes,
            } => {
                if dialect.is_linear() {
                    return Err(PatternError::RequiresPcre2Capability {
                        construct: format!("pcre2 pattern cannot be exported to {dialect}"),
                    });
                }
                Ok(ExportedPattern {
                    dialect,
                    core_pattern: raw_pattern.clone(),
                    boundary,
                    max_match_bytes: *max_match_bytes,
                })
            }
        }
    }
}

const MAX_NESTING_DEPTH: usize = 64;

enum ClassElement {
    Single(char),
    Set(ClassItem),
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
    case_insensitive: bool,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            depth: 0,
            case_insensitive: false,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<(usize, char)> {
        let start = self.pos;
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some((start, ch))
    }

    fn syntax_err<T>(position: usize, message: impl Into<String>) -> Result<T, PatternError> {
        Err(PatternError::SyntaxError {
            position,
            message: message.into(),
        })
    }

    fn parse_pattern(&mut self) -> Result<Expr, PatternError> {
        let expr = self.parse_alternation()?;
        if let Some(ch) = self.peek() {
            return Self::syntax_err(self.pos, format!("unexpected trailing character `{ch}`"));
        }
        Ok(expr)
    }

    fn parse_alternation(&mut self) -> Result<Expr, PatternError> {
        let mut branches = Vec::new();
        branches.push(self.parse_concat()?);
        while self.peek() == Some('|') {
            self.bump();
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(Expr::Empty))
        } else {
            Ok(Expr::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Expr, PatternError> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            items.push(self.parse_quantified()?);
        }
        match items.len() {
            0 => Ok(Expr::Empty),
            1 => Ok(items.pop().unwrap_or(Expr::Empty)),
            _ => Ok(Expr::Concat(items)),
        }
    }

    fn parse_quantified(&mut self) -> Result<Expr, PatternError> {
        if let Some(ch) = self.peek()
            && matches!(ch, '?' | '*' | '+' | '{')
        {
            return Self::syntax_err(self.pos, format!("quantifier `{ch}` has no preceding atom"));
        }

        let atom = self.parse_atom()?;
        let Some((q_pos, q_ch)) = self.peek().map(|c| (self.pos, c)) else {
            return Ok(atom);
        };

        match q_ch {
            '*' => Err(PatternError::RequiresPcre2Capability {
                construct: String::from("*"),
            }),
            '+' => Err(PatternError::RequiresPcre2Capability {
                construct: String::from("+"),
            }),
            '?' => {
                self.bump();
                self.reject_stacked_quantifier("?")?;
                Ok(Expr::Repeat {
                    atom: Box::new(atom),
                    min: 0,
                    max: 1,
                })
            }
            '{' => {
                let (min, max) = self.parse_bounded_quantifier(q_pos)?;
                self.reject_stacked_quantifier("{m,n}")?;
                Ok(Expr::Repeat {
                    atom: Box::new(atom),
                    min,
                    max,
                })
            }
            _ => Ok(atom),
        }
    }

    fn reject_stacked_quantifier(&self, first: &str) -> Result<(), PatternError> {
        match self.peek() {
            Some('+') => Err(PatternError::RequiresPcre2Capability {
                construct: format!("possessive quantifier `{first}+`"),
            }),
            Some('?') => Self::syntax_err(
                self.pos,
                format!("lazy quantifier `{first}?` is not supported in linear Pattern IR"),
            ),
            Some(c @ ('*' | '{')) => Self::syntax_err(
                self.pos,
                format!("unexpected quantifier `{c}` after `{first}`"),
            ),
            _ => Ok(()),
        }
    }

    fn parse_bounded_quantifier(
        &mut self,
        open_pos: usize,
    ) -> Result<(usize, usize), PatternError> {
        self.bump(); // consume '{'
        let min =
            self.parse_quantifier_number(open_pos)?
                .ok_or_else(|| PatternError::SyntaxError {
                    position: open_pos,
                    message: String::from("malformed repetition quantifier"),
                })?;

        match self.peek() {
            Some('}') => {
                self.bump();
                Ok((min, min))
            }
            Some(',') => {
                self.bump();
                if self.peek() == Some('}') {
                    return Err(PatternError::RequiresPcre2Capability {
                        construct: String::from("{m,}"),
                    });
                }
                let max = self.parse_quantifier_number(open_pos)?.ok_or_else(|| {
                    PatternError::SyntaxError {
                        position: open_pos,
                        message: String::from("malformed repetition upper bound"),
                    }
                })?;
                if self.peek() != Some('}') {
                    return Self::syntax_err(
                        self.pos,
                        "expected `}` to close repetition quantifier",
                    );
                }
                self.bump();
                if min > max {
                    return Self::syntax_err(open_pos, "quantifier minimum exceeds maximum");
                }
                Ok((min, max))
            }
            _ => Self::syntax_err(open_pos, "malformed repetition quantifier"),
        }
    }

    fn parse_quantifier_number(&mut self, open_pos: usize) -> Result<Option<usize>, PatternError> {
        let mut value: usize = 0;
        let mut saw_digit = false;
        while let Some(ch) = self.peek() {
            if let Some(digit) = ch.to_digit(10) {
                saw_digit = true;
                self.bump();
                value = value
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(digit as usize))
                    .ok_or_else(|| PatternError::SyntaxError {
                        position: open_pos,
                        message: String::from("repetition quantifier overflows integer bounds"),
                    })?;
            } else {
                break;
            }
        }
        Ok(saw_digit.then_some(value))
    }

    fn parse_atom(&mut self) -> Result<Expr, PatternError> {
        let Some((pos, ch)) = self.peek().map(|c| (self.pos, c)) else {
            return Self::syntax_err(self.pos, "unexpected end of pattern");
        };

        match ch {
            '(' => self.parse_group(),
            '[' => self.parse_char_class(),
            '.' => {
                self.bump();
                Ok(Expr::Dot)
            }
            '^' => Err(PatternError::RequiresPcre2Capability {
                construct: String::from("^"),
            }),
            '$' => Err(PatternError::RequiresPcre2Capability {
                construct: String::from("$"),
            }),
            '\\' => self.parse_escape_atom(),
            ')' | ']' | '}' => {
                Self::syntax_err(pos, format!("unexpected closing delimiter `{ch}`"))
            }
            _ => {
                self.bump();
                Ok(Expr::Literal(ch))
            }
        }
    }

    fn parse_group(&mut self) -> Result<Expr, PatternError> {
        let open_pos = self.pos;
        self.bump(); // consume '('

        let case_insensitive = if self.rest().starts_with('?') {
            let rest = self.rest();
            if rest.starts_with("?:") {
                self.pos += 2;
                false
            } else if rest.starts_with("?i:") {
                self.pos += 3;
                true
            } else if rest.starts_with("?=") {
                return Err(PatternError::RequiresPcre2Capability {
                    construct: String::from("lookahead (?=...)"),
                });
            } else if rest.starts_with("?!") {
                return Err(PatternError::RequiresPcre2Capability {
                    construct: String::from("negative lookahead (?!...)"),
                });
            } else if rest.starts_with("?<=") {
                return Err(PatternError::RequiresPcre2Capability {
                    construct: String::from("lookbehind (?<=...)"),
                });
            } else if rest.starts_with("?<!") {
                return Err(PatternError::RequiresPcre2Capability {
                    construct: String::from("negative lookbehind (?<!...)"),
                });
            } else if rest.starts_with("?>") {
                return Err(PatternError::RequiresPcre2Capability {
                    construct: String::from("atomic group (?>...)"),
                });
            } else if rest.starts_with("?<") || rest.starts_with("?P<") {
                return Err(PatternError::RequiresPcre2Capability {
                    construct: String::from("named capture group"),
                });
            } else if rest.starts_with("?i)") {
                return Self::syntax_err(open_pos, "inline flag must be scoped as (?i:...)");
            } else {
                return Err(PatternError::RequiresPcre2Capability {
                    construct: String::from("extended group syntax (?...)"),
                });
            }
        } else {
            false
        };

        if self.depth >= MAX_NESTING_DEPTH {
            return Self::syntax_err(
                open_pos,
                format!("pattern nesting depth exceeds limit {MAX_NESTING_DEPTH}"),
            );
        }

        let prev_ci = self.case_insensitive;
        self.depth += 1;
        self.case_insensitive = prev_ci || case_insensitive;
        let inner_res = self.parse_alternation();
        self.depth -= 1;
        self.case_insensitive = prev_ci;
        let inner = inner_res?;

        if self.peek() != Some(')') {
            return Self::syntax_err(open_pos, "unclosed group `(`");
        }
        self.bump();
        Ok(Expr::Group {
            case_insensitive,
            inner: Box::new(inner),
        })
    }

    fn parse_escape_atom(&mut self) -> Result<Expr, PatternError> {
        let esc_pos = self.pos;
        self.bump(); // consume '\'
        let Some((_, ch)) = self.bump() else {
            return Self::syntax_err(esc_pos, "trailing backslash");
        };

        match ch {
            'd' => Ok(Expr::Shorthand(Shorthand::Digit)),
            'D' => Ok(Expr::Shorthand(Shorthand::NonDigit)),
            'w' => Ok(Expr::Shorthand(Shorthand::Word)),
            'W' => Ok(Expr::Shorthand(Shorthand::NonWord)),
            's' => Ok(Expr::Shorthand(Shorthand::Space)),
            'S' => Ok(Expr::Shorthand(Shorthand::NonSpace)),
            'p' | 'P' => {
                let negated = ch == 'P';
                let property = self.parse_unicode_property(esc_pos)?;
                Ok(Expr::Unicode { property, negated })
            }
            'b' | 'B' | 'A' | 'Z' | 'z' | 'G' | 'K' | 'R' | 'X' => {
                Err(PatternError::RequiresPcre2Capability {
                    construct: format!("\\{ch}"),
                })
            }
            '1'..='9' => Err(PatternError::RequiresPcre2Capability {
                construct: format!("backreference \\{ch}"),
            }),
            't' => Ok(Expr::Literal('\t')),
            'n' => Ok(Expr::Literal('\n')),
            'r' => Ok(Expr::Literal('\r')),
            'f' => Ok(Expr::Literal('\x0C')),
            'v' => Ok(Expr::Literal('\x0B')),
            'x' => Ok(Expr::Literal(self.parse_hex_byte(esc_pos)?)),
            _ if ch.is_ascii_punctuation() || ch == ' ' => Ok(Expr::Literal(ch)),
            _ => Self::syntax_err(esc_pos, format!("unsupported escape sequence `\\{ch}`")),
        }
    }

    fn parse_unicode_property(&mut self, esc_pos: usize) -> Result<UnicodeProperty, PatternError> {
        if self.peek() != Some('{') {
            return Self::syntax_err(esc_pos, "expected `{` after `\\p`/`\\P`");
        }
        self.bump();
        let name_start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == '}' {
                let name = &self.src[name_start..self.pos];
                self.bump();
                return match name {
                    "Cyrillic" => Ok(UnicodeProperty::Cyrillic),
                    "L" | "Letter" => Ok(UnicodeProperty::Letter),
                    "N" | "Number" => Ok(UnicodeProperty::Number),
                    _ => Self::syntax_err(
                        esc_pos,
                        format!("unsupported Unicode property `{{{name}}}`"),
                    ),
                };
            }
            self.bump();
        }
        Self::syntax_err(esc_pos, "unclosed Unicode property `{`")
    }

    fn parse_hex_byte(&mut self, esc_pos: usize) -> Result<char, PatternError> {
        let mut value: u8 = 0;
        for _ in 0..2 {
            let Some((_, ch)) = self.bump() else {
                return Self::syntax_err(esc_pos, "incomplete `\\xHH` hex escape");
            };
            let Some(digit) = ch.to_digit(16) else {
                return Self::syntax_err(esc_pos, "invalid hex digit in `\\xHH` escape");
            };
            value = (value << 4) | u8::try_from(digit).unwrap_or(0);
        }
        Ok(char::from(value))
    }

    fn parse_char_class(&mut self) -> Result<Expr, PatternError> {
        let open_pos = self.pos;
        self.bump(); // consume '['
        let negated = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };

        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ']' {
                if items.is_empty() {
                    return Self::syntax_err(open_pos, "empty character class");
                }
                self.bump();
                let class = CharClass { negated, items };
                let has_negated_shorthand = class.items.iter().any(|item| {
                    matches!(
                        item,
                        ClassItem::Shorthand(
                            Shorthand::NonDigit | Shorthand::NonWord | Shorthand::NonSpace
                        )
                    )
                });
                if class.negated
                    && has_negated_shorthand
                    && !(0u8..=127).map(char::from).any(|c| {
                        crate::matcher::matches_char_class(&class, c, self.case_insensitive)
                    })
                {
                    return Self::syntax_err(open_pos, "unsatisfiable negated character class");
                }
                return Ok(Expr::CharClass(class));
            }

            let elem_pos = self.pos;
            let first = self.parse_class_element()?;
            match first {
                ClassElement::Single(start_ch) => {
                    if self.peek() == Some('-') && !self.rest()[1..].starts_with(']') {
                        self.bump(); // consume '-'
                        let end_pos = self.pos;
                        let second = self.parse_class_element()?;
                        let ClassElement::Single(end_ch) = second else {
                            return Self::syntax_err(
                                end_pos,
                                "character class range cannot end with shorthand class",
                            );
                        };
                        if start_ch > end_ch {
                            return Self::syntax_err(
                                elem_pos,
                                "character class range start exceeds end",
                            );
                        }
                        items.push(ClassItem::Range(start_ch, end_ch));
                    } else {
                        items.push(ClassItem::Char(start_ch));
                    }
                }
                ClassElement::Set(item) => items.push(item),
            }
        }

        Self::syntax_err(open_pos, "unclosed character class `[`")
    }

    fn parse_class_element(&mut self) -> Result<ClassElement, PatternError> {
        let elem_pos = self.pos;
        let Some((_, ch)) = self.bump() else {
            return Self::syntax_err(elem_pos, "unclosed character class");
        };

        if ch != '\\' {
            return Ok(ClassElement::Single(ch));
        }

        let Some((_, esc)) = self.bump() else {
            return Self::syntax_err(elem_pos, "trailing backslash in character class");
        };

        match esc {
            'd' => Ok(ClassElement::Set(ClassItem::Shorthand(Shorthand::Digit))),
            'D' => Ok(ClassElement::Set(ClassItem::Shorthand(Shorthand::NonDigit))),
            'w' => Ok(ClassElement::Set(ClassItem::Shorthand(Shorthand::Word))),
            'W' => Ok(ClassElement::Set(ClassItem::Shorthand(Shorthand::NonWord))),
            's' => Ok(ClassElement::Set(ClassItem::Shorthand(Shorthand::Space))),
            'S' => Ok(ClassElement::Set(ClassItem::Shorthand(Shorthand::NonSpace))),
            'p' | 'P' => {
                let negated = esc == 'P';
                let property = self.parse_unicode_property(elem_pos)?;
                Ok(ClassElement::Set(ClassItem::Unicode { property, negated }))
            }
            't' => Ok(ClassElement::Single('\t')),
            'n' => Ok(ClassElement::Single('\n')),
            'r' => Ok(ClassElement::Single('\r')),
            'f' => Ok(ClassElement::Single('\x0C')),
            'v' => Ok(ClassElement::Single('\x0B')),
            'x' => Ok(ClassElement::Single(self.parse_hex_byte(elem_pos)?)),
            _ if esc.is_ascii_punctuation() || esc == ' ' => Ok(ClassElement::Single(esc)),
            _ => Self::syntax_err(
                elem_pos,
                format!("unsupported escape `\\{esc}` in character class"),
            ),
        }
    }
}
