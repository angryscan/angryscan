//! Linear-time Pattern IR, ASCII-default `max_match_bytes` analyzer, and dialect exporter.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod boundary;
pub mod error;
pub mod export;
pub mod ir;
pub mod matcher;

pub use boundary::{BoundaryRule, BoundarySpec};
pub use error::{Dialect, MAX_MATCH_BYTES, PatternError};
pub use export::ExportedPattern;
pub use ir::{LinearPattern, PatternSpec};
pub use matcher::MatchSpan;
