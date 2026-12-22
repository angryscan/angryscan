//! Format-aware transactional masking trait (`FormatRewriter`), flat implementation, and dispatcher.

use std::fmt;
use std::path::Path;

use crate::key::KeyLookup;
use crate::masker::{MaskItem, MaskOptions, MaskOutcome, TransactionalMasker};
use crate::verify::{DetectorCatalog, extract_flat_file_range};

/// Format-aware transactional masking contract implemented by flat and container rewriters.
pub trait FormatRewriter: Send + Sync {
    /// Human-readable rewriter name for diagnostics and registry inspection.
    fn rewriter_name(&self) -> &'static str;

    /// Returns `true` if this rewriter handles `(file_path, items, options)`.
    fn supports(&self, file_path: &Path, items: &[MaskItem], options: &MaskOptions<'_>) -> bool;

    /// Returns `true` when this rewriter is a rejection guard (such as a non-goal extension guard)
    /// that intentionally rejects matching files with `UnsupportedLocator`.
    fn is_rejection_guard(&self) -> bool {
        false
    }

    /// Executes transactional masking for `items` in `file_path`.
    fn mask_batch(
        &self,
        file_path: &Path,
        items: &[MaskItem],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome;
}

/// Default [`FormatRewriter`] delegating flat `[FileByteRange]` batches to [`TransactionalMasker`].
#[derive(Debug, Clone, Copy, Default)]
pub struct FlatFileRewriter;

impl FormatRewriter for FlatFileRewriter {
    fn rewriter_name(&self) -> &'static str {
        "flat-file"
    }

    fn supports(&self, _file_path: &Path, items: &[MaskItem], _options: &MaskOptions<'_>) -> bool {
        items
            .iter()
            .all(|item| extract_flat_file_range(&item.locator).is_some())
    }

    fn mask_batch(
        &self,
        file_path: &Path,
        items: &[MaskItem],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        TransactionalMasker::mask_batch(file_path, items, catalog, keys, options)
    }
}

/// Ordered registry dispatching [`MaskItem`] batches to the first matching [`FormatRewriter`].
pub struct MaskDispatcher {
    rewriters: Vec<Box<dyn FormatRewriter>>,
}

impl Default for MaskDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MaskDispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&'static str> = self.rewriters.iter().map(|r| r.rewriter_name()).collect();
        f.debug_struct("MaskDispatcher")
            .field("rewriters", &names)
            .finish()
    }
}

impl MaskDispatcher {
    /// Creates a [`MaskDispatcher`] pre-populated with [`FlatFileRewriter`] as the fallback rewriter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rewriters: vec![Box::new(FlatFileRewriter)],
        }
    }

    /// Creates an empty [`MaskDispatcher`] with no registered rewriters.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            rewriters: Vec::new(),
        }
    }

    /// Prepends a [`FormatRewriter`] so it is checked before existing rewriters (including flat fallback).
    pub fn prepend_rewriter(&mut self, rewriter: Box<dyn FormatRewriter>) {
        self.rewriters.insert(0, rewriter);
    }

    /// Builder helper that prepends `rewriter` before existing rewriters.
    #[must_use]
    pub fn with_rewriter(mut self, rewriter: Box<dyn FormatRewriter>) -> Self {
        self.prepend_rewriter(rewriter);
        self
    }

    /// Appends a [`FormatRewriter`] at the end of the dispatch chain.
    pub fn push_rewriter(&mut self, rewriter: Box<dyn FormatRewriter>) {
        self.rewriters.push(rewriter);
    }

    /// Returns the ordered names of registered rewriters.
    #[must_use]
    pub fn rewriter_names(&self) -> Vec<&'static str> {
        self.rewriters.iter().map(|r| r.rewriter_name()).collect()
    }

    /// Returns `true` if a non-guard [`FormatRewriter`] supports `(virtual_path, items, opts)`
    /// without performing any disk I/O.
    #[must_use]
    pub fn can_handle(
        &self,
        virtual_path: &Path,
        items: &[MaskItem],
        opts: &MaskOptions<'_>,
    ) -> bool {
        for rewriter in &self.rewriters {
            if rewriter.supports(virtual_path, items, opts) {
                return !rewriter.is_rejection_guard();
            }
        }
        false
    }

    /// Dispatches a single [`MaskItem`] to the first supporting [`FormatRewriter`].
    #[must_use]
    pub fn mask_single(
        &self,
        file_path: &Path,
        item: &MaskItem,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        self.mask_batch(
            file_path,
            std::slice::from_ref(item),
            catalog,
            keys,
            options,
        )
    }

    /// Dispatches `items` to the first supporting [`FormatRewriter`], or returns
    /// [`MaskOutcome::UnsupportedLocator`] if none matches.
    #[must_use]
    pub fn mask_batch(
        &self,
        file_path: &Path,
        items: &[MaskItem],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        for rewriter in &self.rewriters {
            if rewriter.supports(file_path, items, options) {
                return rewriter.mask_batch(file_path, items, catalog, keys, options);
            }
        }
        MaskOutcome::UnsupportedLocator
    }
}
