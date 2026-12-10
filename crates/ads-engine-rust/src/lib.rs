//! Single-pass pure-Rust detection engine (`AnchorLane`, `RegexLane`, `TokenLane`).

#![forbid(unsafe_code)]

mod anchor_lane;
mod case_fold;
mod common;
mod hir;
mod regex_lane;
mod token_lane;
mod unicode_tables;

use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_pack::Detector;
use ads_validate::DictionaryProvider;

use anchor_lane::AnchorLane;
pub use case_fold::{
    align_utf8_left, align_utf8_right, contains_ascii_cyrillic_ci, eq_folded_ascii_cyrillic,
    fold_ascii_cyrillic_char, fold_ascii_cyrillic_into, fold_ascii_cyrillic_str,
    has_left_word_unicode_boundary, has_right_word_unicode_boundary, is_word_unicode_char,
};
pub use common::EngineScratch;
use common::validate_budget;
pub use hir::expr_to_hir;
use regex_lane::RegexLane;
use token_lane::TokenLane;

/// Minimum allowed non-zero scratch buffer budget in bytes (`4 KiB`).
pub const ADS_SCRATCH_MIN_BYTES: usize = 4096;

/// Default per-worker scratch buffer budget in bytes (`4 MiB`).
pub const DEFAULT_SCRATCH_MAX_BYTES: usize = 4 * 1024 * 1024;

static NEXT_PLAN_ID: AtomicU64 = AtomicU64::new(1);

/// Active execution tier selected for a worker's [`EngineScratch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EngineTier {
    /// Tier 0: immutable `dense::DFA` (`<= 256 KiB`) in `EngineProgram` (`0 B` lazy cache).
    DenseDfa,
    /// Tier 1: RE2-style `hybrid::dfa::DFA` with bounded lazy caches in `EngineScratch`.
    HybridDfa,
    /// Tier 2: compact `0 B` lazy-cache fallback using `dense::DFA` (if built) or `PatternScratch`.
    CompactFallback,
}

/// Errors produced during engine compilation, scratch allocation, and scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// Requested budget or observed working buffer usage exceeded `limit`.
    ScratchLimitExceeded {
        /// Requested bytes or observed usage in bytes.
        used_or_requested: usize,
        /// Minimum allowed budget or configured `max_bytes` limit.
        limit: usize,
    },
    /// Supplied scratch belongs to a different compiled program (`plan_id` mismatch).
    PlanMismatch {
        /// `plan_id` of the supplied [`EngineProgram`].
        expected_plan_id: u64,
        /// `plan_id` stored in the supplied [`EngineScratch`].
        actual_plan_id: u64,
    },
    /// Pattern, recognizer, or automaton compilation failure.
    CompileError(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScratchLimitExceeded {
                used_or_requested,
                limit,
            } => write!(
                f,
                "scratch budget limit exceeded: {used_or_requested} bytes vs limit {limit} bytes"
            ),
            Self::PlanMismatch {
                expected_plan_id,
                actual_plan_id,
            } => write!(
                f,
                "scratch plan mismatch: expected plan_id {expected_plan_id}, got {actual_plan_id}"
            ),
            Self::CompileError(msg) => write!(f, "engine compile error: {msg}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// Boundary matching mode for dynamic literal [`UserSignatureInput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserSigBoundary {
    /// Matches anywhere as a substring.
    Substring,
    /// Requires left `WordUnicode` boundary.
    WordPrefix,
    /// Requires both left and right `WordUnicode` boundaries.
    WholeWord,
}

/// Dynamic user-supplied literal signature input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserSignatureInput<'a> {
    /// Literal UTF-8 string to match.
    pub literal: &'a str,
    /// Boundary restriction around matched spans.
    pub boundary_mode: UserSigBoundary,
    /// Enables ASCII + Cyrillic case-folding.
    pub case_insensitive: bool,
}

/// Pack detector rule input paired with its owning dictionary provider.
#[derive(Clone, Copy)]
pub struct RuleInput<'a> {
    /// Detector specification.
    pub detector: &'a Detector,
    /// Owning pack dictionary provider.
    pub dictionaries: &'a dyn DictionaryProvider,
}

impl fmt::Debug for RuleInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleInput")
            .field("detector_key", &self.detector.key)
            .finish_non_exhaustive()
    }
}

/// Candidate match span emitted by [`EngineProgram::scan_window`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CandidateSpan {
    /// Index into compiled rules (`0..detector_rule_count` for detectors,
    /// `detector_rule_count..rule_count` for user signatures).
    pub rule_index: usize,
    /// Inclusive UTF-8 start byte offset in `ScanWindowContext::text`.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset in `ScanWindowContext::text`.
    pub end: usize,
}

/// Input slice and boundary metadata for a single synchronous window scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanWindowContext<'a> {
    /// UTF-8 window text buffer.
    pub text: &'a str,
    /// Ownership range `[start, end)` relative to `text` for deduplicating overlapping stripes.
    pub core_range: Range<usize>,
    /// `true` if `text` starts at the beginning of the object/field.
    pub is_bof: bool,
    /// `true` if `text` ends at the end of the object/field.
    pub is_eof: bool,
    /// `true` when scanning a structured table cell (`scan_record`).
    pub is_cell: bool,
}

/// Compiled, immutable, thread-safe single-pass detection program (`Send + Sync`).
#[derive(Debug)]
pub struct EngineProgram {
    plan_id: u64,
    detector_rule_count: usize,
    user_signature_count: usize,
    anchor_lane: AnchorLane,
    regex_lane: RegexLane,
    token_lane: TokenLane,
}

impl EngineProgram {
    /// Compiles a detection program from detector rules and dynamic user signatures.
    pub fn compile(
        rules: &[RuleInput<'_>],
        user_signatures: &[UserSignatureInput<'_>],
    ) -> Result<Self, EngineError> {
        let indexed_rules: Vec<(usize, &Detector, &dyn DictionaryProvider)> = rules
            .iter()
            .enumerate()
            .map(|(idx, r)| (idx, r.detector, r.dictionaries))
            .collect();

        let anchor_lane = AnchorLane::build(&indexed_rules, user_signatures)?;
        let regex_lane = RegexLane::build(&indexed_rules)?;
        let token_lane = TokenLane::build(&indexed_rules)?;
        let plan_id = NEXT_PLAN_ID.fetch_add(1, Ordering::Relaxed);

        Ok(Self {
            plan_id,
            detector_rule_count: rules.len(),
            user_signature_count: user_signatures.len(),
            anchor_lane,
            regex_lane,
            token_lane,
        })
    }

    /// Returns the unique runtime identifier of this compiled program.
    #[must_use]
    pub const fn plan_id(&self) -> u64 {
        self.plan_id
    }

    /// Returns the number of detector rules in this program.
    #[must_use]
    pub const fn detector_rule_count(&self) -> usize {
        self.detector_rule_count
    }

    /// Returns the number of user signature rules in this program.
    #[must_use]
    pub const fn user_signature_count(&self) -> usize {
        self.user_signature_count
    }

    /// Returns total rules (`detector_rule_count + user_signature_count`).
    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.detector_rule_count + self.user_signature_count
    }

    /// Returns `true` if `RegexLane` uses a Tier 0 immutable `dense::DFA`.
    #[must_use]
    pub const fn has_dense_dfa(&self) -> bool {
        self.regex_lane.has_dense_dfa()
    }

    /// Scans `ctx` in a single pass across all active lanes and returns deduplicated candidate spans.
    pub fn scan_window<'s>(
        &self,
        scratch: &'s mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<&'s [CandidateSpan], EngineError> {
        if scratch.plan_id != self.plan_id {
            return Err(EngineError::PlanMismatch {
                expected_plan_id: self.plan_id,
                actual_plan_id: scratch.plan_id,
            });
        }
        scratch.reset();
        scratch.charge_bytes(0)?;

        self.anchor_lane.scan(scratch, ctx)?;
        self.regex_lane.scan(scratch, ctx)?;
        self.token_lane.scan(scratch, ctx)?;

        scratch.candidates.sort_unstable();
        scratch.candidates.dedup();
        scratch.charge_bytes(0)?;
        Ok(&scratch.candidates)
    }
}

impl EngineScratch {
    /// Allocates a worker scratch buffer bound to `program` under `budget_max_bytes`.
    pub fn new(program: &EngineProgram, budget_max_bytes: usize) -> Result<Self, EngineError> {
        let validated = validate_budget(budget_max_bytes)?;
        let (tier, fwd_cache, rev_cache, fwd_limit, rev_limit) =
            program.regex_lane.allocate_scratch_caches(validated);
        Self::init(
            program.plan_id,
            validated,
            tier,
            fwd_cache,
            rev_cache,
            fwd_limit,
            rev_limit,
        )
    }
}
