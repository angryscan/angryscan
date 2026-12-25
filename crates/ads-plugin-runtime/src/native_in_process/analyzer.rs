//! In-process `Analyzer` plugin execution (`analyze_batch`).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use ads_plugin::{
    ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK, ADS_SPAN_SIGNAL_BOOST_ONLY,
    AdsChunkInputV1, AdsPluginOpsV1, AdsSlice, AdsSpanFindingV1, PluginError,
};

use crate::types::{RuntimeChunkInput, RuntimeSpanFinding};

use super::codecs::{decode_utf8_required, opt_str_ptr, slice_ptr};
use super::library::LoadedNativePlugin;

impl LoadedNativePlugin {
    /// Invokes `analyze_batch` on an `Analyzer` plugin.
    #[allow(unsafe_code)]
    pub fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        let AdsPluginOpsV1::Analyzer(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let analyze_fn = ops
            .analyze_batch
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("analyzer missing analyze_batch"),
            })?;
        let free_fn = ops
            .free_findings
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("analyzer missing free_findings"),
            })?;

        let raw_chunks: Vec<AdsChunkInputV1> = chunks
            .iter()
            .map(|c| {
                let (field_ptr, field_len) = opt_str_ptr(c.field_name.as_deref());
                AdsChunkInputV1 {
                    chunk_id: c.chunk_id,
                    data: AdsSlice {
                        ptr: if c.data.is_empty() {
                            ptr::null()
                        } else {
                            c.data.as_ptr()
                        },
                        len: c.data.len(),
                    },
                    field_name_utf8: field_ptr,
                    field_name_len: field_len,
                }
            })
            .collect();

        let mut out_ptr: *mut AdsSpanFindingV1 = ptr::null_mut();
        let mut out_count: usize = 0;
        let chunks_ptr = slice_ptr(&raw_chunks);

        // SAFETY: `raw_chunks` borrows `chunks`, which outlives this call.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            analyze_fn(
                self.state,
                chunks_ptr,
                raw_chunks.len(),
                &raw mut out_ptr,
                &raw mut out_count,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("analyze_batch returned non-OK status"),
            });
        }

        let mut findings = Vec::with_capacity(out_count);
        let parse_res: Result<(), PluginError> = (|| {
            if out_count > 0 {
                if out_ptr.is_null() {
                    return Err(PluginError::PluginInvocationFailed {
                        status: ADS_ERR_INVALID_ARGUMENT,
                        message: String::from(
                            "analyze_batch returned NULL findings with count > 0",
                        ),
                    });
                }
                // SAFETY: Plugin guarantees `[out_ptr, out_ptr + out_count)` is valid until `free_findings`.
                let raw_slice = unsafe { slice::from_raw_parts(out_ptr, out_count) };
                for item in raw_slice {
                    if item.reserved != [0; 4] {
                        return Err(PluginError::PluginInvocationFailed {
                            status: ADS_ERR_INVALID_ARGUMENT,
                            message: String::from(
                                "analyze_batch returned non-zero reserved bytes in ads_span_finding_v1_t",
                            ),
                        });
                    }
                    // SAFETY: String pointer valid until `free_findings`.
                    let detector_key = unsafe {
                        decode_utf8_required(item.detector_key_utf8, item.detector_key_len)
                    }?;
                    findings.push(RuntimeSpanFinding {
                        chunk_id: item.chunk_id,
                        detector_key,
                        start: item.start,
                        end: item.end,
                        confidence_bp: item.confidence_bp,
                        external_llr: (item.has_external_llr != 0).then_some(item.external_llr),
                        signal_flags: item.signal_flags & ADS_SPAN_SIGNAL_BOOST_ONLY,
                    });
                }
            }
            Ok(())
        })();

        if !out_ptr.is_null() {
            // SAFETY: Releases plugin-allocated findings array returned by `analyze_batch`.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                free_fn(self.state, out_ptr, out_count);
            }));
        }

        parse_res?;
        Ok(findings)
    }
}
