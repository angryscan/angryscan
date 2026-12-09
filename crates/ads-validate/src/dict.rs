//! Zero-allocation `no_std` dictionary representations (`BinTable`, `FstSet`) and provider traits.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::iter::FusedIterator;

use serde::{Deserialize, Serialize};

/// Default prefix lengths probed by `BinTableLookup` when `prefix_lens` is `None`.
pub const DEFAULT_BIN_PREFIX_LENS: &[u8] = &[6, 8];

/// Zero-allocation dictionary membership contract.
pub trait DictionaryLookup {
    /// Returns `true` if `key` is present in the dictionary.
    fn contains(&self, key: &[u8]) -> bool;
}

/// Provides compiled dictionaries by `dict_ref` during candidate validation.
pub trait DictionaryProvider {
    /// Returns the compiled prefix table for `dict_ref`, if present.
    fn bin_table(&self, dict_ref: &str) -> Option<&BinTable>;
    /// Returns the compiled FST set for `dict_ref`, if present.
    fn fst_set(&self, dict_ref: &str) -> Option<&FstSet>;
}

impl<T: DictionaryProvider + ?Sized> DictionaryProvider for &T {
    fn bin_table(&self, dict_ref: &str) -> Option<&BinTable> {
        (**self).bin_table(dict_ref)
    }

    fn fst_set(&self, dict_ref: &str) -> Option<&FstSet> {
        (**self).fst_set(dict_ref)
    }
}

/// Empty [`DictionaryProvider`] returning `None` for all dictionary references.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopDictionaryProvider;

impl DictionaryProvider for NoopDictionaryProvider {
    fn bin_table(&self, _dict_ref: &str) -> Option<&BinTable> {
        None
    }

    fn fst_set(&self, _dict_ref: &str) -> Option<&FstSet> {
        None
    }
}

/// In-memory map-backed [`DictionaryProvider`] suitable for packs and tests.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InMemoryDictionaryProvider {
    bin_tables: BTreeMap<String, BinTable>,
    fst_sets: BTreeMap<String, FstSet>,
}

impl InMemoryDictionaryProvider {
    /// Creates an empty dictionary provider.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bin_tables: BTreeMap::new(),
            fst_sets: BTreeMap::new(),
        }
    }

    /// Inserts or replaces a [`BinTable`] under `dict_ref`.
    pub fn insert_bin_table(&mut self, dict_ref: impl Into<String>, table: BinTable) {
        self.bin_tables.insert(dict_ref.into(), table);
    }

    /// Inserts or replaces an [`FstSet`] under `dict_ref`.
    pub fn insert_fst_set(&mut self, dict_ref: impl Into<String>, set: FstSet) {
        self.fst_sets.insert(dict_ref.into(), set);
    }
}

impl DictionaryProvider for InMemoryDictionaryProvider {
    fn bin_table(&self, dict_ref: &str) -> Option<&BinTable> {
        self.bin_tables.get(dict_ref)
    }

    fn fst_set(&self, dict_ref: &str) -> Option<&FstSet> {
        self.fst_sets.get(dict_ref)
    }
}

/// Packed sorted byte-slice table supporting zero-allocation binary-search prefix lookups.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BinTable {
    data: Vec<u8>,
    offsets: Vec<u32>,
}

/// Borrowed view over a [`BinTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinTableRef<'a> {
    data: &'a [u8],
    offsets: &'a [u32],
}

impl BinTable {
    /// Builds a sorted, deduplicated [`BinTable`] from arbitrary byte entries.
    #[must_use]
    pub fn from_entries<I, B>(entries: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let mut items: Vec<Vec<u8>> = entries.into_iter().map(|e| e.as_ref().to_vec()).collect();
        items.sort();
        items.dedup();

        if items.is_empty() {
            return Self::default();
        }

        let total_bytes: usize = items.iter().map(Vec::len).sum();
        let mut data = Vec::with_capacity(total_bytes);
        let mut offsets = Vec::with_capacity(items.len() + 1);
        offsets.push(0);
        for item in items {
            data.extend_from_slice(&item);
            let end = u32::try_from(data.len()).expect("BinTable data exceeds u32::MAX bytes");
            offsets.push(end);
        }

        Self { data, offsets }
    }

    /// Returns a borrowed [`BinTableRef`] view.
    #[must_use]
    pub fn as_ref(&self) -> BinTableRef<'_> {
        BinTableRef {
            data: &self.data,
            offsets: &self.offsets,
        }
    }

    /// Returns the number of entries in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    /// Returns `true` when the table contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns entry at `idx` if within bounds.
    #[must_use]
    pub fn get(&self, idx: usize) -> Option<&[u8]> {
        self.as_ref().get(idx)
    }

    /// Returns the 0-based index of `key` in the sorted table (zero heap allocations).
    #[must_use]
    pub fn index_of(&self, key: &[u8]) -> Option<usize> {
        self.as_ref().index_of(key)
    }

    /// Returns an iterator over all entries in sorted order (zero heap allocations).
    #[must_use]
    pub fn iter(&self) -> BinTableIter<'_> {
        self.as_ref().iter()
    }

    /// Returns `true` if `key` is an exact entry in the table (zero heap allocations).
    #[must_use]
    pub fn contains(&self, key: &[u8]) -> bool {
        self.as_ref().contains(key)
    }

    /// Returns `true` if any prefix of `value` with length in `prefix_lens` matches an entry.
    ///
    /// For valid UTF-8 inputs, lengths are measured in Unicode scalar values (fast-pathed for ASCII);
    /// otherwise byte lengths are used.
    #[must_use]
    pub fn contains_any_prefix(&self, value: &[u8], prefix_lens: &[u8]) -> bool {
        self.as_ref().contains_any_prefix(value, prefix_lens)
    }
}

impl DictionaryLookup for BinTable {
    fn contains(&self, key: &[u8]) -> bool {
        self.as_ref().contains(key)
    }
}

impl<'a> BinTableRef<'a> {
    /// Constructs a [`BinTableRef`] from raw packed data and monotonic `offsets`.
    #[must_use]
    pub const fn from_parts(data: &'a [u8], offsets: &'a [u32]) -> Self {
        Self { data, offsets }
    }

    /// Returns the number of entries in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    /// Returns `true` when the table contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns entry at `idx` if within bounds.
    #[must_use]
    pub fn get(&self, idx: usize) -> Option<&'a [u8]> {
        let next_idx = idx.checked_add(1)?;
        let start = *self.offsets.get(idx)? as usize;
        let end = *self.offsets.get(next_idx)? as usize;
        self.data.get(start..end)
    }

    /// Returns the 0-based index of `key` in the sorted table (zero heap allocations).
    #[must_use]
    pub fn index_of(&self, key: &[u8]) -> Option<usize> {
        let mut lo = 0usize;
        let mut hi = self.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let entry = self.get(mid)?;
            match entry.cmp(key) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// Returns an iterator over all entries in sorted order (zero heap allocations).
    #[must_use]
    pub fn iter(&self) -> BinTableIter<'a> {
        BinTableIter {
            table: *self,
            front: 0,
            back: self.len(),
        }
    }

    /// Returns `true` if `key` is an exact entry in the table (zero heap allocations).
    #[must_use]
    pub fn contains(&self, key: &[u8]) -> bool {
        self.index_of(key).is_some()
    }

    /// Returns `true` if any prefix of `value` with length in `prefix_lens` matches an entry.
    #[must_use]
    pub fn contains_any_prefix(&self, value: &[u8], prefix_lens: &[u8]) -> bool {
        if self.is_empty() || prefix_lens.is_empty() {
            return false;
        }
        if !value.is_ascii() {
            if let Ok(s) = core::str::from_utf8(value) {
                for &plen in prefix_lens {
                    let len = plen as usize;
                    if len == 0 {
                        continue;
                    }
                    if let Some((byte_end, ch)) = s.char_indices().nth(len - 1) {
                        let prefix_end = byte_end + ch.len_utf8();
                        if self.contains(&value[..prefix_end]) {
                            return true;
                        }
                    }
                }
                return false;
            }
        }
        for &plen in prefix_lens {
            let len = plen as usize;
            if len > 0 && value.get(..len).is_some_and(|prefix| self.contains(prefix)) {
                return true;
            }
        }
        false
    }
}

impl DictionaryLookup for BinTableRef<'_> {
    fn contains(&self, key: &[u8]) -> bool {
        BinTableRef::contains(self, key)
    }
}

/// Zero-allocation iterator over entries of a [`BinTable`] or [`BinTableRef`].
#[derive(Debug, Clone)]
pub struct BinTableIter<'a> {
    table: BinTableRef<'a>,
    front: usize,
    back: usize,
}

impl<'a> Iterator for BinTableIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.front >= self.back {
            return None;
        }
        let Some(item) = self.table.get(self.front) else {
            self.front = self.back;
            return None;
        };
        self.front += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.back.saturating_sub(self.front);
        (remaining, Some(remaining))
    }
}

impl DoubleEndedIterator for BinTableIter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.front >= self.back {
            return None;
        }
        let next_back = self.back - 1;
        let Some(item) = self.table.get(next_back) else {
            self.front = self.back;
            return None;
        };
        self.back = next_back;
        Some(item)
    }
}

impl ExactSizeIterator for BinTableIter<'_> {}
impl FusedIterator for BinTableIter<'_> {}

impl<'a> IntoIterator for BinTableRef<'a> {
    type Item = &'a [u8];
    type IntoIter = BinTableIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &BinTableRef<'a> {
    type Item = &'a [u8];
    type IntoIter = BinTableIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &'a BinTable {
    type Item = &'a [u8];
    type IntoIter = BinTableIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct FstState {
    trans_start: u32,
    trans_len: u16,
    is_final: bool,
}

/// Pure-Rust `no_std` byte-level finite state acceptor for exact dictionary membership.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FstSet {
    states: Vec<FstState>,
    trans_bytes: Vec<u8>,
    trans_targets: Vec<u32>,
    entry_count: u32,
}

/// Borrowed view over an [`FstSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FstSetRef<'a> {
    states: &'a [FstState],
    trans_bytes: &'a [u8],
    trans_targets: &'a [u32],
    entry_count: usize,
}

impl FstSet {
    /// Builds a deterministic finite state acceptor from arbitrary byte keys.
    #[must_use]
    pub fn from_entries<I, B>(entries: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let mut items: Vec<Vec<u8>> = entries.into_iter().map(|e| e.as_ref().to_vec()).collect();
        items.sort();
        items.dedup();

        if items.is_empty() {
            return Self::default();
        }

        let entry_count = u32::try_from(items.len()).expect("FstSet entry_count exceeds u32::MAX");
        let mut states = Vec::new();
        let mut trans_bytes = Vec::new();
        let mut trans_targets = Vec::new();

        states.push(FstState {
            trans_start: 0,
            trans_len: 0,
            is_final: false,
        });

        let mut queue = VecDeque::new();
        queue.push_back((0usize, 0usize, items.len(), 0usize));

        while let Some((state_idx, start, end, depth)) = queue.pop_front() {
            let is_final = items[start].len() == depth;
            let mut cursor = start + usize::from(is_final);

            let trans_start =
                u32::try_from(trans_bytes.len()).expect("FstSet transitions exceed u32::MAX");
            let mut trans_len = 0u16;

            while cursor < end {
                let byte = items[cursor][depth];
                let group_start = cursor;
                cursor += 1;
                while cursor < end && items[cursor][depth] == byte {
                    cursor += 1;
                }
                let child_idx = u32::try_from(states.len()).expect("FstSet states exceed u32::MAX");
                states.push(FstState {
                    trans_start: 0,
                    trans_len: 0,
                    is_final: false,
                });
                trans_bytes.push(byte);
                trans_targets.push(child_idx);
                trans_len += 1;
                queue.push_back((child_idx as usize, group_start, cursor, depth + 1));
            }

            states[state_idx] = FstState {
                trans_start,
                trans_len,
                is_final,
            };
        }

        Self {
            states,
            trans_bytes,
            trans_targets,
            entry_count,
        }
    }

    /// Returns a borrowed [`FstSetRef`] view.
    #[must_use]
    pub fn as_ref(&self) -> FstSetRef<'_> {
        FstSetRef {
            states: &self.states,
            trans_bytes: &self.trans_bytes,
            trans_targets: &self.trans_targets,
            entry_count: self.entry_count as usize,
        }
    }

    /// Returns the number of unique keys stored in the set.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entry_count as usize
    }

    /// Returns `true` when the set contains no keys.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// Returns `true` if `key` is accepted by the automaton (zero heap allocations).
    #[must_use]
    pub fn contains(&self, key: &[u8]) -> bool {
        self.as_ref().contains(key)
    }

    /// Returns `true` if the byte stream `bytes` is accepted by the automaton (zero heap allocations).
    #[must_use]
    pub fn contains_iter<I>(&self, bytes: I) -> bool
    where
        I: IntoIterator<Item = u8>,
    {
        self.as_ref().contains_iter(bytes)
    }
}

impl DictionaryLookup for FstSet {
    fn contains(&self, key: &[u8]) -> bool {
        self.as_ref().contains(key)
    }
}

impl FstSetRef<'_> {
    /// Returns the number of unique keys in the set.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entry_count
    }

    /// Returns `true` when the set contains no keys.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// Returns `true` if `key` is accepted by the automaton (zero heap allocations).
    #[must_use]
    pub fn contains(&self, key: &[u8]) -> bool {
        self.contains_iter(key.iter().copied())
    }

    /// Returns `true` if the byte stream `bytes` is accepted by the automaton (zero heap allocations).
    #[must_use]
    pub fn contains_iter<I>(&self, bytes: I) -> bool
    where
        I: IntoIterator<Item = u8>,
    {
        if self.states.is_empty() {
            return false;
        }
        let mut state_idx = 0usize;
        for b in bytes {
            let Some(&state) = self.states.get(state_idx) else {
                return false;
            };
            let start = state.trans_start as usize;
            let Some(end) = start.checked_add(usize::from(state.trans_len)) else {
                return false;
            };
            let Some(edge_bytes) = self.trans_bytes.get(start..end) else {
                return false;
            };
            let Ok(pos) = edge_bytes.binary_search(&b) else {
                return false;
            };
            let Some(&next) = self.trans_targets.get(start + pos) else {
                return false;
            };
            state_idx = next as usize;
        }
        self.states.get(state_idx).is_some_and(|s| s.is_final)
    }
}

impl DictionaryLookup for FstSetRef<'_> {
    fn contains(&self, key: &[u8]) -> bool {
        FstSetRef::contains(self, key)
    }
}
