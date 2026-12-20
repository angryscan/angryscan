//! Linear-time Pattern IR, ASCII-default `max_match_bytes` analyzer, and dialect exporter.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod boundary;
pub mod error;
pub mod export;
pub mod ir;
pub mod matcher;
mod overlap;
mod prefix;

pub use boundary::{BoundaryRule, BoundarySpec};
pub use error::{Dialect, MAX_MATCH_BYTES, PatternError, ScratchBudgetExceeded};
pub use export::ExportedPattern;
pub use ir::{CharClass, ClassItem, Expr, LinearPattern, PatternSpec, Shorthand, UnicodeProperty};
pub use matcher::{MAX_NFA_STATES, MatchSpan, PatternScratch};
pub use overlap::SuffixOverlapClass;
pub use prefix::LiteralPrefix;
