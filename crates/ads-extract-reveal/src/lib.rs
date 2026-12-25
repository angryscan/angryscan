//! Format-aware On-Demand Reveal locator resolution and transactional
//! format-preserving masking rewriters (`ads-extract-reveal`), bridging
//! [`ads_extract`] format readers and [`ads_reveal`] cryptographic verification.

#![forbid(unsafe_code)]

pub mod resolver;
pub mod rewriter;

pub use resolver::{
    DEFAULT_MAX_REVEAL_STAGE_BYTES, FormatLocatorResolver, LocatorResolverDelegate,
    ResolvedPluginLeafText, SourceByteReader,
};
pub use rewriter::{
    CsvFormatRewriter, DocxFormatRewriter, XlsxFormatRewriter, default_mask_dispatcher,
    default_mask_dispatcher_with_governor, register_format_rewriters,
    register_format_rewriters_with_governor,
};
