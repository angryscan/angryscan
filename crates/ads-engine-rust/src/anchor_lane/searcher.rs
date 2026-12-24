//! Multi-anchor prefilter (`packed::Searcher` / `AhoCorasick`), streaming folded-anchor
//! automaton (`nfa::contiguous::NFA` / `nfa::noncontiguous::NFA`), and phrase `LiteralSet` DFA.

use std::collections::BTreeMap;

use aho_corasick::automaton::Automaton;
use aho_corasick::nfa::{contiguous, noncontiguous};
use aho_corasick::{AhoCorasick, AhoCorasickKind, Anchored, MatchKind, Span as AcSpan, packed};

use crate::EngineError;
use crate::case_fold::{align_utf8_right, fold_ascii_cyrillic_to_buf};

const STACK_FOLD_BUF_BYTES: usize = 256;
const STACK_FOLD_STEP_BYTES: usize = STACK_FOLD_BUF_BYTES - 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnchorTrigger {
    PrefixRule { rule_slot: usize },
    UserSignature { sig_idx: usize },
    UserDictionary { dict_idx: usize, lit_len: usize },
    KeyValue { kv_idx: usize, key_len: usize },
    DelimitedPair { dp_idx: usize, delim_len: usize },
    AnchoredWindow { aw_idx: usize, lit_len: usize },
}

#[derive(Debug)]
struct AnchorDispatch {
    self_triggers: Vec<AnchorTrigger>,
    self_and_prefix_triggers: Vec<AnchorTrigger>,
    strict_extensions: Vec<usize>,
}

#[derive(Debug)]
enum AnchorBackend {
    Packed(packed::Searcher),
    AhoCorasick(AhoCorasick),
}

#[derive(Debug)]
pub(crate) struct AnchorSearcher {
    backend: AnchorBackend,
    unique_literals: Vec<Vec<u8>>,
    dispatches: Vec<AnchorDispatch>,
}

impl AnchorSearcher {
    pub(crate) fn build(
        entries: Vec<(Vec<u8>, AnchorTrigger)>,
    ) -> Result<Option<Self>, EngineError> {
        let Some((unique_literals, self_trigger_lists)) = group_anchor_entries(entries) else {
            return Ok(None);
        };

        let mut packed_cfg = packed::Config::new();
        packed_cfg.match_kind(packed::MatchKind::LeftmostLongest);
        let mut builder = packed_cfg.builder();
        builder.extend(&unique_literals);

        if let Some(searcher) = builder.build() {
            let mut dispatches = Vec::with_capacity(unique_literals.len());
            for i in 0..unique_literals.len() {
                let mut self_and_prefix_triggers = Vec::new();
                let mut strict_extensions = Vec::new();
                for j in 0..unique_literals.len() {
                    if unique_literals[i].starts_with(&unique_literals[j]) {
                        for &t in &self_trigger_lists[j] {
                            if !self_and_prefix_triggers.contains(&t) {
                                self_and_prefix_triggers.push(t);
                            }
                        }
                    }
                    if j != i && unique_literals[j].starts_with(&unique_literals[i]) {
                        strict_extensions.push(j);
                    }
                }
                dispatches.push(AnchorDispatch {
                    self_triggers: self_trigger_lists[i].clone(),
                    self_and_prefix_triggers,
                    strict_extensions,
                });
            }

            Ok(Some(Self {
                backend: AnchorBackend::Packed(searcher),
                unique_literals,
                dispatches,
            }))
        } else {
            let ac = AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .build(&unique_literals)
                .map_err(|e| EngineError::CompileError(format!("anchor AC build error: {e}")))?;

            let dispatches = self_trigger_lists
                .into_iter()
                .map(|self_triggers| AnchorDispatch {
                    self_triggers,
                    self_and_prefix_triggers: Vec::new(),
                    strict_extensions: Vec::new(),
                })
                .collect();

            Ok(Some(Self {
                backend: AnchorBackend::AhoCorasick(ac),
                unique_literals: Vec::new(),
                dispatches,
            }))
        }
    }

    pub(crate) fn scan(
        &self,
        haystack: &[u8],
        pos_limit: usize,
        mut on_trigger: impl FnMut(usize, AnchorTrigger) -> Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        match &self.backend {
            AnchorBackend::Packed(searcher) => {
                let mut cursor = 0usize;
                while cursor < haystack.len() && cursor < pos_limit {
                    let Some(mat) =
                        searcher.find_in(haystack, AcSpan::from(cursor..haystack.len()))
                    else {
                        break;
                    };
                    let mstart = mat.start();
                    if mstart >= pos_limit {
                        break;
                    }
                    let pat_idx = mat.pattern().as_usize();
                    let dispatch = &self.dispatches[pat_idx];
                    for &trig in &dispatch.self_and_prefix_triggers {
                        on_trigger(mstart, trig)?;
                    }
                    for &ext_idx in &dispatch.strict_extensions {
                        let ext_lit = &self.unique_literals[ext_idx];
                        if haystack[mstart..].starts_with(ext_lit) {
                            for &trig in &self.dispatches[ext_idx].self_triggers {
                                on_trigger(mstart, trig)?;
                            }
                        }
                    }
                    cursor = mstart + 1;
                }
            }
            AnchorBackend::AhoCorasick(ac) => {
                // `find_overlapping_iter` yields matches ordered by `mat.end()`, not `mat.start()`,
                // so a shorter overlap match with `mstart >= pos_limit` may precede a longer match
                // starting before `pos_limit`.
                for mat in ac.find_overlapping_iter(haystack) {
                    let mstart = mat.start();
                    if mstart >= pos_limit {
                        continue;
                    }
                    let pat_idx = mat.pattern().as_usize();
                    for &trig in &self.dispatches[pat_idx].self_triggers {
                        on_trigger(mstart, trig)?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
enum FoldedAutomaton {
    Contiguous(contiguous::NFA),
    NonContiguous(noncontiguous::NFA),
}

/// Streaming case-folded anchor matcher that traverses an Aho-Corasick [`Automaton`]
/// directly over a fixed `<= 256 B` UTF-8-aligned stack buffer (`0 B` in `EngineScratch.folded_buf`).
#[derive(Debug)]
pub(crate) struct FoldedAnchorSearcher {
    automaton: FoldedAutomaton,
    dispatches: Vec<Vec<AnchorTrigger>>,
}

impl FoldedAnchorSearcher {
    pub(crate) fn build(
        entries: Vec<(Vec<u8>, AnchorTrigger)>,
    ) -> Result<Option<Self>, EngineError> {
        let Some((unique_literals, dispatches)) = group_anchor_entries(entries) else {
            return Ok(None);
        };

        let automaton = if let Ok(nfa) = contiguous::Builder::new()
            .match_kind(MatchKind::Standard)
            .build(&unique_literals)
        {
            FoldedAutomaton::Contiguous(nfa)
        } else {
            let nfa = noncontiguous::Builder::new()
                .match_kind(MatchKind::Standard)
                .build(&unique_literals)
                .map_err(|e| {
                    EngineError::CompileError(format!("folded anchor NFA build error: {e}"))
                })?;
            FoldedAutomaton::NonContiguous(nfa)
        };

        Ok(Some(Self {
            automaton,
            dispatches,
        }))
    }

    pub(crate) fn scan_streaming(
        &self,
        text: &str,
        on_trigger: impl FnMut(usize, AnchorTrigger) -> Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        match &self.automaton {
            FoldedAutomaton::Contiguous(nfa) => {
                scan_folded_automaton(nfa, &self.dispatches, text, on_trigger)
            }
            FoldedAutomaton::NonContiguous(nfa) => {
                scan_folded_automaton(nfa, &self.dispatches, text, on_trigger)
            }
        }
    }
}

fn scan_folded_automaton<A: Automaton>(
    aut: &A,
    dispatches: &[Vec<AnchorTrigger>],
    text: &str,
    mut on_trigger: impl FnMut(usize, AnchorTrigger) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    let len = text.len();
    if len == 0 {
        return Ok(());
    }

    let mut sid = aut
        .start_state(Anchored::No)
        .map_err(|e| EngineError::CompileError(format!("folded anchor start_state error: {e}")))?;
    let mut fold_buf = [0u8; STACK_FOLD_BUF_BYTES];
    let mut pos = 0usize;

    while pos < len {
        let target = pos.saturating_add(STACK_FOLD_STEP_BYTES).min(len);
        let chunk_end = align_utf8_right(text, target);
        let chunk_len = fold_ascii_cyrillic_to_buf(&text[pos..chunk_end], &mut fold_buf);

        for (rel_idx, &b) in fold_buf[..chunk_len].iter().enumerate() {
            sid = aut.next_state(Anchored::No, sid, b);
            if aut.is_special(sid) && aut.is_match(sid) {
                let match_end = pos + rel_idx + 1;
                let match_count = aut.match_len(sid);
                for m_idx in 0..match_count {
                    let pid = aut.match_pattern(sid, m_idx);
                    let pat_len = aut.pattern_len(pid);
                    let match_start = match_end - pat_len;
                    for &trig in &dispatches[pid.as_usize()] {
                        on_trigger(match_start, trig)?;
                    }
                }
            }
        }

        pos = chunk_end;
    }

    Ok(())
}

type GroupedAnchorEntries = (Vec<Vec<u8>>, Vec<Vec<AnchorTrigger>>);

fn group_anchor_entries(entries: Vec<(Vec<u8>, AnchorTrigger)>) -> Option<GroupedAnchorEntries> {
    if entries.is_empty() {
        return None;
    }

    let mut grouped: BTreeMap<Vec<u8>, Vec<AnchorTrigger>> = BTreeMap::new();
    for (lit, trig) in entries {
        if lit.is_empty() {
            continue;
        }
        let list = grouped.entry(lit).or_default();
        if !list.contains(&trig) {
            list.push(trig);
        }
    }
    if grouped.is_empty() {
        return None;
    }

    let unique_literals: Vec<Vec<u8>> = grouped.keys().cloned().collect();
    let trigger_lists: Vec<Vec<AnchorTrigger>> = grouped.into_values().collect();
    Some((unique_literals, trigger_lists))
}

#[derive(Debug)]
pub(crate) struct LiteralSetAutomaton {
    pub(crate) ac: AhoCorasick,
    pub(crate) pattern_to_rules: Vec<Vec<usize>>,
    pub(crate) max_phrase_len: usize,
}

impl LiteralSetAutomaton {
    pub(crate) fn build(rules: &[(usize, Vec<Vec<u8>>)]) -> Result<Option<Self>, EngineError> {
        let mut grouped: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
        for (rule_slot, entries) in rules {
            for entry in entries {
                if entry.is_empty() {
                    continue;
                }
                let list = grouped.entry(entry.clone()).or_default();
                if !list.contains(rule_slot) {
                    list.push(*rule_slot);
                }
            }
        }
        if grouped.is_empty() {
            return Ok(None);
        }

        let patterns: Vec<Vec<u8>> = grouped.keys().cloned().collect();
        let pattern_to_rules: Vec<Vec<usize>> = grouped.into_values().collect();
        let max_phrase_len = patterns.iter().map(Vec::len).max().unwrap_or(0);

        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .kind(Some(AhoCorasickKind::DFA))
            .build(&patterns)
            .map_err(|e| EngineError::CompileError(format!("LiteralSet AC DFA error: {e}")))?;

        Ok(Some(Self {
            ac,
            pattern_to_rules,
            max_phrase_len,
        }))
    }
}
