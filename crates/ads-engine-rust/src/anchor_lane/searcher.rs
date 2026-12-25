//! Multi-anchor prefilter (`packed::Searcher` / `AhoCorasick`), case-folded anchor
//! automaton (`dfa::DFA` `<= 512 KiB` with `nfa::contiguous::NFA` / `nfa::noncontiguous::NFA`
//! fallback), and phrase `LiteralSet` DFA.

use std::collections::BTreeMap;

use aho_corasick::automaton::{Automaton, OverlappingState as AcOverlappingState};
use aho_corasick::dfa;
use aho_corasick::nfa::{contiguous, noncontiguous};
use aho_corasick::{
    AhoCorasick, AhoCorasickKind, Anchored, Input as AcInput, MatchKind, Span as AcSpan, packed,
};

use crate::EngineError;
use crate::case_fold::{align_utf8_left, align_utf8_right, fold_ascii_cyrillic_to_buf};

const FOLDED_DFA_MAX_BYTES: usize = 512 * 1024;
const TIER_TINY_FOLD_BYTES: usize = 64;
const TIER_SMALL_FOLD_BYTES: usize = 256;
const STREAM_FOLD_STEP_BYTES: usize = TIER_SMALL_FOLD_BYTES - 4;
const CHUNK_FOLD_WINDOW_BYTES: usize = 4096;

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
    Dfa(dfa::DFA),
    Contiguous(contiguous::NFA),
    NonContiguous(noncontiguous::NFA),
}

/// Case-folded anchor matcher promoting compact pattern sets (`<= 512 KiB`) to a
/// byte-class `aho_corasick::dfa::DFA` with SIMD prefilter over tiered UTF-8-aligned
/// stack buffers (`64 B` / `256 B` / `4 KiB`, `0 B` in `EngineScratch.folded_buf`),
/// falling back to `contiguous::NFA` above `512 KiB` and state-machine streaming for
/// anchors longer than `CHUNK_FOLD_WINDOW_BYTES / 2` (`> 2 KiB`).
#[derive(Debug)]
pub(crate) struct FoldedAnchorSearcher {
    automaton: FoldedAutomaton,
    dispatches: Vec<Vec<AnchorTrigger>>,
    max_pattern_len: usize,
}

impl FoldedAnchorSearcher {
    pub(crate) fn build(
        entries: Vec<(Vec<u8>, AnchorTrigger)>,
    ) -> Result<Option<Self>, EngineError> {
        let Some((unique_literals, dispatches)) = group_anchor_entries(entries) else {
            return Ok(None);
        };

        let max_pattern_len = unique_literals.iter().map(Vec::len).max().unwrap_or(0);
        let total_pattern_bytes: usize = unique_literals.iter().map(Vec::len).sum();

        let dfa_opt =
            if unique_literals.len() <= 32_768 && total_pattern_bytes <= FOLDED_DFA_MAX_BYTES {
                dfa::Builder::new()
                    .match_kind(MatchKind::Standard)
                    .byte_classes(true)
                    .prefilter(true)
                    .build(&unique_literals)
                    .ok()
                    .filter(|d| d.memory_usage() <= FOLDED_DFA_MAX_BYTES)
            } else {
                None
            };

        let automaton = if let Some(d) = dfa_opt {
            FoldedAutomaton::Dfa(d)
        } else if let Ok(nfa) = contiguous::Builder::new()
            .match_kind(MatchKind::Standard)
            .prefilter(true)
            .build(&unique_literals)
        {
            FoldedAutomaton::Contiguous(nfa)
        } else {
            let nfa = noncontiguous::Builder::new()
                .match_kind(MatchKind::Standard)
                .prefilter(true)
                .build(&unique_literals)
                .map_err(|e| {
                    EngineError::CompileError(format!("folded anchor NFA build error: {e}"))
                })?;
            FoldedAutomaton::NonContiguous(nfa)
        };

        Ok(Some(Self {
            automaton,
            dispatches,
            max_pattern_len,
        }))
    }

    pub(crate) fn scan_streaming(
        &self,
        text: &str,
        on_trigger: impl FnMut(usize, AnchorTrigger) -> Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        match &self.automaton {
            FoldedAutomaton::Dfa(dfa) => scan_folded_tiered(
                dfa,
                &self.dispatches,
                self.max_pattern_len,
                text,
                on_trigger,
            ),
            FoldedAutomaton::Contiguous(nfa) => scan_folded_tiered(
                nfa,
                &self.dispatches,
                self.max_pattern_len,
                text,
                on_trigger,
            ),
            FoldedAutomaton::NonContiguous(nfa) => scan_folded_tiered(
                nfa,
                &self.dispatches,
                self.max_pattern_len,
                text,
                on_trigger,
            ),
        }
    }
}

fn scan_folded_tiered<A: Automaton>(
    aut: &A,
    dispatches: &[Vec<AnchorTrigger>],
    max_pattern_len: usize,
    text: &str,
    on_trigger: impl FnMut(usize, AnchorTrigger) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    let len = text.len();
    if len == 0 {
        return Ok(());
    }

    if len <= TIER_TINY_FOLD_BYTES {
        let mut buf = [0u8; TIER_TINY_FOLD_BYTES];
        let chunk_len = fold_ascii_cyrillic_to_buf(text, &mut buf);
        return emit_overlapping_in_folded_slice(
            aut,
            dispatches,
            &buf[..chunk_len],
            0,
            0,
            on_trigger,
        );
    }

    if len <= TIER_SMALL_FOLD_BYTES {
        let mut buf = [0u8; TIER_SMALL_FOLD_BYTES];
        let chunk_len = fold_ascii_cyrillic_to_buf(text, &mut buf);
        return emit_overlapping_in_folded_slice(
            aut,
            dispatches,
            &buf[..chunk_len],
            0,
            0,
            on_trigger,
        );
    }

    if max_pattern_len > CHUNK_FOLD_WINDOW_BYTES / 2 {
        return scan_folded_state_machine(aut, dispatches, text, on_trigger);
    }

    scan_folded_chunked_4k(aut, dispatches, max_pattern_len, text, on_trigger)
}

#[inline(never)]
fn scan_folded_chunked_4k<A: Automaton>(
    aut: &A,
    dispatches: &[Vec<AnchorTrigger>],
    max_pattern_len: usize,
    text: &str,
    mut on_trigger: impl FnMut(usize, AnchorTrigger) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    let len = text.len();
    let overlap = max_pattern_len.saturating_sub(1);
    let mut fold_buf = [0u8; CHUNK_FOLD_WINDOW_BYTES];
    let mut chunk_start = 0usize;
    let mut prev_end = 0usize;

    while chunk_start < len {
        let chunk_end = if len - chunk_start <= CHUNK_FOLD_WINDOW_BYTES {
            len
        } else {
            align_utf8_left(text, chunk_start + CHUNK_FOLD_WINDOW_BYTES)
        };
        debug_assert!(chunk_end > chunk_start);
        let chunk_len = fold_ascii_cyrillic_to_buf(&text[chunk_start..chunk_end], &mut fold_buf);

        emit_overlapping_in_folded_slice(
            aut,
            dispatches,
            &fold_buf[..chunk_len],
            chunk_start,
            prev_end,
            &mut on_trigger,
        )?;

        if chunk_end >= len {
            break;
        }
        prev_end = chunk_end;
        let next_start = align_utf8_left(text, chunk_end.saturating_sub(overlap));
        debug_assert!(next_start > chunk_start);
        chunk_start = next_start;
    }

    Ok(())
}

fn emit_overlapping_in_folded_slice<A: Automaton>(
    aut: &A,
    dispatches: &[Vec<AnchorTrigger>],
    folded_chunk: &[u8],
    chunk_start: usize,
    prev_end: usize,
    mut on_trigger: impl FnMut(usize, AnchorTrigger) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    let input = AcInput::new(folded_chunk);
    let mut state = AcOverlappingState::start();
    loop {
        aut.try_find_overlapping(&input, &mut state)
            .map_err(|e| EngineError::CompileError(format!("folded anchor search error: {e}")))?;
        let Some(mat) = state.get_match() else {
            break;
        };
        let abs_match_end = chunk_start + mat.end();
        if abs_match_end <= prev_end {
            continue;
        }
        let abs_match_start = chunk_start + mat.start();
        for &trig in &dispatches[mat.pattern().as_usize()] {
            on_trigger(abs_match_start, trig)?;
        }
    }
    Ok(())
}

fn scan_folded_state_machine<A: Automaton>(
    aut: &A,
    dispatches: &[Vec<AnchorTrigger>],
    text: &str,
    mut on_trigger: impl FnMut(usize, AnchorTrigger) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    let len = text.len();
    let mut sid = aut
        .start_state(Anchored::No)
        .map_err(|e| EngineError::CompileError(format!("folded anchor start_state error: {e}")))?;
    let mut fold_buf = [0u8; TIER_SMALL_FOLD_BYTES];
    let mut pos = 0usize;

    while pos < len {
        let target = pos.saturating_add(STREAM_FOLD_STEP_BYTES).min(len);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_fold::fold_ascii_cyrillic_str;

    #[test]
    fn folded_searcher_promotes_to_dfa_under_512kib_and_falls_back_above_cap() {
        let small_entries = vec![
            (
                fold_ascii_cyrillic_str("пароль").into_bytes(),
                AnchorTrigger::UserSignature { sig_idx: 0 },
            ),
            (
                fold_ascii_cyrillic_str("api_key").into_bytes(),
                AnchorTrigger::UserSignature { sig_idx: 1 },
            ),
        ];
        let small = FoldedAnchorSearcher::build(small_entries)
            .expect("build")
            .expect("non-empty");
        assert!(matches!(small.automaton, FoldedAutomaton::Dfa(_)));

        // > 512 KiB pattern set falls back to Contiguous NFA while matching identically.
        let large_entries: Vec<(Vec<u8>, AnchorTrigger)> = (0..10_000usize)
            .map(|i| {
                (
                    format!("anchor_entry_long_prefix_{i:06}_tail_xyz").into_bytes(),
                    AnchorTrigger::UserSignature { sig_idx: i },
                )
            })
            .collect();
        let large = FoldedAnchorSearcher::build(large_entries)
            .expect("build large")
            .expect("non-empty");
        assert!(matches!(
            large.automaton,
            FoldedAutomaton::Contiguous(_) | FoldedAutomaton::NonContiguous(_)
        ));

        let mut hits = Vec::new();
        let text = format!(
            "{} ANCHOR_ENTRY_LONG_PREFIX_004242_TAIL_XYZ {}",
            "я".repeat(2100),
            "б".repeat(500)
        );
        large
            .scan_streaming(&text, |pos, trig| {
                hits.push((pos, trig));
                Ok(())
            })
            .expect("scan large");
        assert_eq!(
            hits,
            vec![(4201, AnchorTrigger::UserSignature { sig_idx: 4242 })]
        );
    }

    #[test]
    fn cyrillic_2byte_chunk_boundary_splits_and_overlapping_dedup() {
        // Test overlapping Cyrillic + ASCII anchors across every byte offset (odd & even)
        // crossing the 4096 B chunk boundary and its overlap start.
        let entries = vec![
            (
                fold_ascii_cyrillic_str("пароль_ёж_секрет").into_bytes(),
                AnchorTrigger::UserSignature { sig_idx: 0 },
            ),
            (
                fold_ascii_cyrillic_str("ёж").into_bytes(),
                AnchorTrigger::UserSignature { sig_idx: 1 },
            ),
            (
                fold_ascii_cyrillic_str("секрет").into_bytes(),
                AnchorTrigger::UserSignature { sig_idx: 2 },
            ),
        ];
        let searcher = FoldedAnchorSearcher::build(entries)
            .expect("build")
            .expect("some");
        assert!(matches!(searcher.automaton, FoldedAutomaton::Dfa(_)));

        let needle_raw = "ПаРоЛь_Ёж_СеКрЕт";
        for ascii_bias in [0usize, 1] {
            for cyr_pairs in 2030..=2060usize {
                let mut text = String::with_capacity(9000);
                if ascii_bias == 1 {
                    text.push('x');
                }
                for _ in 0..cyr_pairs {
                    text.push('Ж'); // 2-byte Cyrillic padding so 4096 cuts mid-scalar on odd bias
                }
                let expected_start = text.len();
                text.push_str(needle_raw);
                for _ in 0..300 {
                    text.push('ю');
                }

                let mut hits = Vec::new();
                searcher
                    .scan_streaming(&text, |pos, trig| {
                        hits.push((pos, trig));
                        Ok(())
                    })
                    .expect("scan");

                // Exact 3 hits: "ёж" inside, full "пароль_ёж_секрет", and suffix "секрет" (same end!), zero duplicates.
                let yozh_offset = expected_start + "ПаРоЛь_".len();
                let sekret_offset = expected_start + "ПаРоЛь_Ёж_".len();
                assert_eq!(
                    hits,
                    vec![
                        (yozh_offset, AnchorTrigger::UserSignature { sig_idx: 1 }),
                        (expected_start, AnchorTrigger::UserSignature { sig_idx: 0 }),
                        (sekret_offset, AnchorTrigger::UserSignature { sig_idx: 2 }),
                    ],
                    "failed at ascii_bias={ascii_bias}, cyr_pairs={cyr_pairs}, expected_start={expected_start}"
                );
            }
        }
    }

    #[test]
    fn long_anchors_over_2kib_fallback_to_state_machine_across_cyrillic_boundaries() {
        // 1300 Cyrillic chars = 2600 bytes (> 2048 B = CHUNK_FOLD_WINDOW_BYTES / 2)
        let raw_anchor_upper = format!("ЁЖ_СТАРТ_{}_ФИНИШ", "Я".repeat(1300));
        let folded_anchor = fold_ascii_cyrillic_str(&raw_anchor_upper);
        assert!(folded_anchor.len() > CHUNK_FOLD_WINDOW_BYTES / 2);

        let searcher = FoldedAnchorSearcher::build(vec![
            (
                folded_anchor.into_bytes(),
                AnchorTrigger::UserSignature { sig_idx: 0 },
            ),
            (
                fold_ascii_cyrillic_str("финиш").into_bytes(),
                AnchorTrigger::UserSignature { sig_idx: 1 },
            ),
        ])
        .expect("build")
        .expect("some");

        for pad_bytes in [0usize, 63, 64, 251, 252, 253, 4095] {
            let mut text = if pad_bytes % 2 == 1 {
                format!("x{}", "д".repeat(pad_bytes / 2))
            } else {
                "д".repeat(pad_bytes / 2)
            };
            let expected_start = text.len();
            let mixed_instance = format!("ёж_старт_{}_ФиНиШ", "я".repeat(1300));
            let finish_start = expected_start + mixed_instance.len() - "ФиНиШ".len();
            text.push_str(&mixed_instance);
            text.push_str(" хвост");

            let mut hits = Vec::new();
            searcher
                .scan_streaming(&text, |pos, trig| {
                    hits.push((pos, trig));
                    Ok(())
                })
                .expect("scan >2KiB anchor");

            assert_eq!(
                hits,
                vec![
                    (expected_start, AnchorTrigger::UserSignature { sig_idx: 0 }),
                    (finish_start, AnchorTrigger::UserSignature { sig_idx: 1 }),
                ],
                "failed for >2KiB anchor at pad_bytes={pad_bytes}"
            );
        }
    }
}
