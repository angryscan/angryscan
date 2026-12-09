//! Embeddable C11-ABI library for L0 detectors, validators, and masking (`libangryscan_detect`).

pub mod runtime;

#[cfg(feature = "export-c-symbols")]
pub mod exports;
