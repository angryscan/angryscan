//! Isolated synchronous [`SandboxService`] for testing custom rules on text
//! and unsaved/existing [`ScanProfileConfig`]s on a single local file without
//! creating a `ScanStore` or leaking raw PII / `value_hmac`.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ads_config::{
    CONFIG_SCHEMA_VERSION, MAX_RULE_GROUPS, MAX_USER_DICTIONARY_FILE_BYTES, ScanProfileConfig,
    UserDictionaryConfig, UserRegexConfig, UserSignatureConfig, WorkspaceStore, validate_safe_id,
};
use ads_detect::{
    CompiledUserRegex, DetectError, DetectionPlan, DetectionScratch, MAX_USER_DICTIONARY_ENTRIES,
    MAX_USER_DICTIONARY_ENTRY_BYTES, PlanOptions, ScratchBudget, UserDictionaryRule, scan_text,
};
use ads_extract::{ExtractorRegistry, RandomAccessSource};
use ads_flow::{
    ContextStorePolicy, DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent,
    FsFileReader, MAX_STORED_CONTEXT_BYTES, OpenedObject, PipelineConfig, PipelineError,
    ScanPipeline,
};
use ads_mask::{MaskConfig, MaskStrategy, mask_str_with_label};
use ads_mem::AntiBombLimits;
use ads_reveal::DEFAULT_CONTEXT_RADIUS_CHARS;
use ads_sink::{
    ErrorKind as SinkErrorKind, FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus,
    ResultSink, ScanProgressSnapshot, ScanSummary, SinkError, SkipReason, TelemetryTracker,
    WorkerResultWriter,
};
use ads_types::{FindingFlags, IncludeRawValues, Locator, PluginFaultSummary, Severity};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::fingerprint::collect_active_analyzer_fingerprint_meta;
use crate::sanitize::sanitize_error_or_detail_text;
use crate::workspace::Workspace;

/// Maximum UTF-8 byte length accepted by [`SandboxService::test_custom_rule_on_text`] (`256 KiB`).
pub const SANDBOX_MAX_TEXT_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte length allowed for a custom rule literal, regex pattern, or dictionary entry (`4 KiB`).
pub const SANDBOX_MAX_PATTERN_BYTES: usize = 4 * 1024;

/// Maximum number of matches/findings returned by sandbox test calls (`500`).
pub const SANDBOX_MAX_MATCHES: usize = 500;

/// Maximum local file size accepted by [`SandboxService::test_profile_on_file`] (`32 MiB`).
pub const SANDBOX_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Hard wall-clock timeout enforced by [`SandboxService::test_profile_on_file`] (`10 s`).
pub const SANDBOX_FILE_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_PROFILE_NAME_LEN: usize = 256;

/// Custom rule variant accepted by [`SandboxService::test_custom_rule_on_text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxCustomRule {
    /// Literal signature rule (`UserSignatureConfig`).
    Signature(UserSignatureConfig),
    /// Linear regex rule (`UserRegexConfig`).
    Regex(UserRegexConfig),
    /// Inline or file-backed dictionary rule (`UserDictionaryConfig`).
    Dictionary(UserDictionaryConfig),
}

/// Privacy-safe single match returned by [`SandboxService::test_custom_rule_on_text`].
///
/// Never contains raw matched PII or `value_hmac`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxRuleMatch {
    /// Inclusive UTF-8 start byte offset in the input text.
    pub start_byte: usize,
    /// Exclusive UTF-8 end byte offset in the input text.
    pub end_byte: usize,
    /// Canonical detector key of the tested custom rule.
    pub detector_key: String,
    /// Configured severity of the tested custom rule.
    pub severity: Severity,
    /// Confidence in basis points (`0..=10_000`).
    pub confidence_bps: u16,
    /// Masked preview of the matched span.
    pub masked_preview: String,
    /// Sanitized surrounding context with all overlapping/neighboring matches masked (`MaskAllFindings`).
    pub masked_context: Option<String>,
}

/// Privacy-safe summary returned by [`SandboxService::test_custom_rule_on_text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxRuleTestResult {
    /// Non-empty matches capped at [`SANDBOX_MAX_MATCHES`].
    pub matches: Vec<SandboxRuleMatch>,
    /// `true` when more than [`SANDBOX_MAX_MATCHES`] matches were found and output was truncated.
    pub truncated: bool,
    /// Wall-clock execution time in milliseconds.
    pub elapsed_ms: u64,
    /// Total UTF-8 byte length of the scanned text.
    pub total_scanned_bytes: usize,
}

/// Privacy-safe finding returned by [`SandboxService::test_profile_on_file`].
///
/// Never contains raw matched PII or `value_hmac`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxFileFinding {
    /// Canonical detector key.
    pub detector_key: String,
    /// Canonical detector category (e.g. `"pii"`, `"user_signature"`, `"user_regex"`, `"user_dictionary"`).
    pub category: String,
    /// Finding severity level.
    pub severity: Severity,
    /// Calibrated confidence in basis points (`0..=10_000`).
    pub confidence_bps: u16,
    /// Structural [`Locator`] identifying where the finding occurred inside the file.
    pub locator: Locator,
    /// Masked preview of the matched value.
    pub masked_preview: String,
    /// Sanitized surrounding context with all overlapping/neighboring findings masked (`MaskAllFindings`).
    pub masked_context: Option<String>,
    /// `true` when an external validator returned `Verdict::Unknown` (`UNVERIFIED_PLUGIN_ERROR`).
    pub unverified: bool,
}

/// Privacy-safe summary returned by [`SandboxService::test_profile_on_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxFileTestResult {
    /// Detected file format reported by the extractor (e.g. `"xlsx"`, `"text"`).
    pub format: Option<String>,
    /// Opened regular file size in bytes.
    pub file_size_bytes: u64,
    /// Total bytes scanned by the extractor.
    pub scanned_bytes: u64,
    /// Privacy-safe findings capped at [`SANDBOX_MAX_MATCHES`].
    pub findings: Vec<SandboxFileFinding>,
    /// `true` when more than [`SANDBOX_MAX_MATCHES`] findings were emitted and output was truncated.
    pub truncated: bool,
    /// Wall-clock execution time in milliseconds.
    pub elapsed_ms: u64,
}

/// Configurable options for [`SandboxService::test_profile_on_file_with_options`].
///
/// Both `timeout` and `max_file_bytes` are clamped to the hard sandbox ceilings
/// ([`SANDBOX_FILE_TIMEOUT`] and [`SANDBOX_MAX_FILE_BYTES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxFileTestOptions {
    /// Wall-clock timeout (clamped to `<= SANDBOX_FILE_TIMEOUT`).
    pub timeout: Duration,
    /// Maximum allowed file size in bytes (clamped to `<= SANDBOX_MAX_FILE_BYTES`).
    pub max_file_bytes: u64,
    /// Sanitized context radius in Unicode scalar values around each finding.
    pub context_radius_chars: usize,
}

impl Default for SandboxFileTestOptions {
    fn default() -> Self {
        Self {
            timeout: SANDBOX_FILE_TIMEOUT,
            max_file_bytes: SANDBOX_MAX_FILE_BYTES,
            context_radius_chars: DEFAULT_CONTEXT_RADIUS_CHARS,
        }
    }
}

/// Isolated synchronous sandbox facade for testing custom rules on text and unsaved/existing
/// profiles on a single regular file without mutating the [`Workspace`] or creating a `ScanStore`.
#[derive(Debug, Clone, Copy)]
pub struct SandboxService<'a> {
    workspace: &'a Workspace,
}

impl<'a> SandboxService<'a> {
    /// Creates a [`SandboxService`] bound to `workspace`.
    #[must_use]
    pub const fn new(workspace: &'a Workspace) -> Self {
        Self { workspace }
    }

    /// Compiles and tests a single [`SandboxCustomRule`] against `text` in memory.
    ///
    /// Draft rules with `enabled == false` are intentionally tested as enabled, and workspace
    /// profile `min_severity` / `disabled_categories` filters are ignored so callers can test
    /// the rule in isolation. Zero-length matches (e.g. from `a*` or `\b`) are discarded without
    /// looping, and output is capped at [`SANDBOX_MAX_MATCHES`].
    pub fn test_custom_rule_on_text(
        &self,
        rule: &SandboxCustomRule,
        text: &str,
    ) -> Result<SandboxRuleTestResult, AppError> {
        let started = Instant::now();

        if text.len() > SANDBOX_MAX_TEXT_BYTES {
            return Err(AppError::InvalidInput(format!(
                "sandbox text length {} exceeds maximum allowed {} bytes",
                text.len(),
                SANDBOX_MAX_TEXT_BYTES
            )));
        }

        let (plan_options, mask_cfg) = self.build_single_rule_plan_options(rule)?;
        let plan =
            DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &plan_options)
                .map_err(|err| AppError::InvalidInput(err.to_string()))?;
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default())?;
        let output = scan_text(&plan, &mut scratch, text, None)?;

        // Drop zero-length matches (e.g. from nullable regexes like `a*` or `\b`) so callers
        // never receive empty spans or infinite-loop artifacts.
        let non_empty_findings: Vec<_> = output
            .findings
            .into_iter()
            .filter(|f| f.start < f.end && f.end <= text.len())
            .collect();

        let truncated = non_empty_findings.len() > SANDBOX_MAX_MATCHES;
        let mut all_spans: Vec<(usize, usize)> = non_empty_findings
            .iter()
            .map(|f| (f.start, f.end))
            .collect();
        all_spans.sort_unstable();
        let max_span_len = all_spans
            .iter()
            .map(|&(s, e)| e.saturating_sub(s))
            .max()
            .unwrap_or(0);

        let mut matches = Vec::with_capacity(non_empty_findings.len().min(SANDBOX_MAX_MATCHES));
        for finding in non_empty_findings.into_iter().take(SANDBOX_MAX_MATCHES) {
            let raw_slice = &text[finding.start..finding.end];
            let masked_preview = mask_str_with_label(raw_slice, &mask_cfg, &finding.detector_key);
            let masked_context = Some(build_masked_text_context(
                text,
                finding.start,
                finding.end,
                &all_spans,
                max_span_len,
                &mask_cfg,
                &finding.detector_key,
                DEFAULT_CONTEXT_RADIUS_CHARS,
            ));
            matches.push(SandboxRuleMatch {
                start_byte: finding.start,
                end_byte: finding.end,
                detector_key: finding.detector_key,
                severity: finding.severity,
                confidence_bps: finding.confidence_bp,
                masked_preview,
                masked_context,
            });
        }

        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(SandboxRuleTestResult {
            matches,
            truncated,
            elapsed_ms,
            total_scanned_bytes: text.len(),
        })
    }

    /// Tests an unsaved or existing [`ScanProfileConfig`] against a single local regular file
    /// using default sandbox limits (`<= 32 MiB`, `<= 10 s` wall-clock timeout, 0 `ScanStore`).
    pub fn test_profile_on_file(
        &self,
        profile: &ScanProfileConfig,
        file_path: &Path,
    ) -> Result<SandboxFileTestResult, AppError> {
        self.test_profile_on_file_with_options(
            profile,
            file_path,
            &SandboxFileTestOptions::default(),
        )
    }

    /// Tests an unsaved or existing [`ScanProfileConfig`] against a single local regular file
    /// with caller-supplied [`SandboxFileTestOptions`] clamped to [`SANDBOX_FILE_TIMEOUT`] and
    /// [`SANDBOX_MAX_FILE_BYTES`].
    #[allow(clippy::too_many_lines)]
    pub fn test_profile_on_file_with_options(
        &self,
        profile: &ScanProfileConfig,
        file_path: &Path,
        options: &SandboxFileTestOptions,
    ) -> Result<SandboxFileTestResult, AppError> {
        let started = Instant::now();
        let effective_timeout = options.timeout.min(SANDBOX_FILE_TIMEOUT);
        let effective_max_file_bytes = options.max_file_bytes.min(SANDBOX_MAX_FILE_BYTES);
        let deadline = started.checked_add(effective_timeout).unwrap_or(started);

        // 1. Validate file safety fail-closed (no symlinks, no directories/FIFOs/devices, <= 32 MiB).
        let reader = open_sandbox_regular_file(file_path, effective_max_file_bytes)?;
        let file_size_bytes = reader.len();

        // 2. Validate unsaved profile, expand rule groups & materialize active dictionary files
        //    strictly via O_NOFOLLOW|O_NONBLOCK descriptors (zero TOCTOU), and compile an isolated
        //    DetectionPlan without mutating Workspace.
        validate_unsaved_profile(profile)?;
        let sandbox_profile =
            materialize_sandbox_profile_for_file(profile, self.workspace.store())?;
        let active_analyzer_fp =
            collect_active_analyzer_fingerprint_meta(self.workspace.analyzer_backends());
        let plan_state = self
            .workspace
            .build_per_scan_plan_state(
                Some(sandbox_profile),
                &[],
                None,
                &active_analyzer_fp,
                self.workspace.active_validators(),
            )
            .map_err(|err| match err {
                AppError::Detect(
                    detect_err @ (DetectError::InvalidPattern { .. }
                    | DetectError::InvalidArgument(_)),
                ) => AppError::InvalidInput(detect_err.to_string()),
                other => other,
            })?;

        if Instant::now() >= deadline {
            return Err(sandbox_timeout_error(effective_timeout));
        }

        // 3. Execute synchronous extraction + detection with 0 worker pools and 0 ScanStore,
        //    bounded by a hard wall-clock deadline that cancels independently of progress events.
        let timed_out = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let deadline_guard =
            WallClockCancelGuard::arm(deadline, Arc::clone(&timed_out), Arc::clone(&cancel))?;

        let file_name = file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        let extension = file_path
            .extension()
            .and_then(|e| e.to_str())
            .filter(|e| !e.is_empty())
            .map(str::to_ascii_lowercase);
        let discovered = DiscoveredObject {
            uri: format!("file://{}", file_path.display()),
            source_id: String::from("sandbox"),
            file_name,
            extension,
            mime_hint: None,
            total_bytes: file_size_bytes,
            source_fingerprint: None,
            opaque_key: String::new(),
        };

        let deadline_source = Arc::new(DeadlineRandomAccessSource {
            inner: reader,
            deadline,
            timed_out: Arc::clone(&timed_out),
            cancel: Arc::clone(&cancel),
        });
        let single_source = SingleFileDataSource {
            object: discovered,
            source: deadline_source,
        };

        let telemetry = Arc::new(TelemetryTracker::new());
        let sink = Arc::new(SandboxResultSink::new(
            Arc::clone(&telemetry),
            deadline,
            Arc::clone(&timed_out),
            Arc::clone(&cancel),
        ));

        let registry = self
            .workspace
            .extractor_registry()
            .cloned()
            .unwrap_or_else(|| Arc::new(ExtractorRegistry::with_builtin_extractors()));
        let read_plan = crate::session::read_plan_for_profile(profile);

        let pipeline_cfg = PipelineConfig {
            io_threads: 0,
            cpu_threads: 0,
            memory_profile: self.workspace.config().memory_profile.to_memory_profile(),
            scan_profile: plan_state.scan_profile,
            read_plan,
            include_raw_values: IncludeRawValues::Disabled,
            context_store_policy: ContextStorePolicy::SanitizedAllFindings {
                radius_chars: options.context_radius_chars,
            },
            master_key: [0u8; 32],
            anti_bomb_limits: AntiBombLimits::default(),
            plan_fingerprint: plan_state.plan_fingerprint,
            analyzer_backends: self.workspace.analyzer_backends().to_vec(),
            custom_validator: self.workspace.custom_validator().cloned(),
            attempt_observer: self.workspace.attempt_observer().cloned(),
            ..PipelineConfig::default()
        };

        let pipeline = ScanPipeline::new(pipeline_cfg);
        let run_res = pipeline.run(
            &single_source,
            Arc::clone(&plan_state.plan),
            registry,
            Arc::clone(self.workspace.governor()),
            Arc::clone(&sink) as Arc<dyn ResultSink>,
            telemetry,
            cancel,
        );
        drop(deadline_guard);

        let (records, truncated, summary) = sink.take_results();

        if timed_out.load(Ordering::Acquire)
            || summary
                .as_ref()
                .is_some_and(|s| s.error_kind == Some(SinkErrorKind::StallTimeout))
        {
            return Err(sandbox_timeout_error(effective_timeout));
        }

        if let Err(err) = run_res {
            if matches!(err, PipelineError::Cancelled) && Instant::now() >= deadline {
                return Err(sandbox_timeout_error(effective_timeout));
            }
            return Err(AppError::Pipeline(err));
        }

        if let Some(ref obj) = summary {
            match obj.status {
                ObjectStatus::Errored => {
                    let msg = obj.error_message.as_deref().map_or_else(
                        || String::from("extraction failed"),
                        sanitize_error_or_detail_text,
                    );
                    return Err(AppError::InvalidInput(format!(
                        "sandbox file scan failed: {msg}"
                    )));
                }
                ObjectStatus::Skipped => {
                    let reason = obj
                        .skip_reason
                        .as_ref()
                        .map_or_else(|| String::from("unknown"), SkipReason::reason_code);
                    return Err(AppError::InvalidInput(format!(
                        "sandbox file skipped ({reason})"
                    )));
                }
                ObjectStatus::Clean | ObjectStatus::Affected => {}
            }
        }

        let plan = &plan_state.plan;
        let findings = records
            .into_iter()
            .map(|rec| finding_record_to_sandbox_finding(rec, plan))
            .collect();

        let (format, scanned_bytes) = match summary {
            Some(obj) => (obj.format, obj.scanned_bytes),
            None => (None, 0),
        };
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(SandboxFileTestResult {
            format,
            file_size_bytes,
            scanned_bytes,
            findings,
            truncated,
            elapsed_ms,
        })
    }

    fn build_single_rule_plan_options(
        self,
        rule: &SandboxCustomRule,
    ) -> Result<(PlanOptions, MaskConfig), AppError> {
        let mut options = PlanOptions::default();
        match rule {
            SandboxCustomRule::Signature(sig) => {
                validate_sandbox_signature(sig)?;
                options.user_signatures.push(sig.to_user_signature());
                Ok((options, sig.mask_default))
            }
            SandboxCustomRule::Regex(regex) => {
                validate_sandbox_regex(regex)?;
                options.user_regexes.push(regex.to_user_regex_rule());
                Ok((options, regex.mask_default))
            }
            SandboxCustomRule::Dictionary(dict) => {
                let resolved =
                    resolve_sandbox_dictionary_rule(dict, self.workspace.paths().config_dir())?;
                let mask_cfg = resolved.mask_default;
                options.user_dictionaries.push(resolved);
                Ok((options, mask_cfg))
            }
        }
    }
}

fn sandbox_timeout_error(timeout: Duration) -> AppError {
    AppError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "sandbox file test timed out after {} ms",
            timeout.as_millis()
        ),
    ))
}

fn validate_mask_char(key: &str, mask_cfg: &MaskConfig) -> Result<(), AppError> {
    if mask_cfg.mask_char == '\0' || mask_cfg.mask_char.is_control() {
        return Err(AppError::InvalidInput(format!(
            "rule '{key}' mask_default.mask_char must not be NUL or control character"
        )));
    }
    Ok(())
}

fn validate_sandbox_signature(sig: &UserSignatureConfig) -> Result<(), AppError> {
    if sig.key.trim().is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "user_signatures.key must not be empty",
        )));
    }
    if sig.literal.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "user signature '{}' literal must not be empty",
            sig.key
        )));
    }
    if sig.literal.len() > SANDBOX_MAX_PATTERN_BYTES {
        return Err(AppError::InvalidInput(format!(
            "user signature '{}' literal length {} exceeds sandbox limit {} bytes",
            sig.key,
            sig.literal.len(),
            SANDBOX_MAX_PATTERN_BYTES
        )));
    }
    validate_mask_char(&sig.key, &sig.mask_default)
}

fn validate_sandbox_regex(regex: &UserRegexConfig) -> Result<(), AppError> {
    if regex.key.trim().is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "user_regexes.key must not be empty",
        )));
    }
    if regex.pattern.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "user regex '{}' pattern must not be empty",
            regex.key
        )));
    }
    if regex.pattern.len() > SANDBOX_MAX_PATTERN_BYTES {
        return Err(AppError::InvalidInput(format!(
            "user regex '{}' pattern length {} exceeds sandbox limit {} bytes",
            regex.key,
            regex.pattern.len(),
            SANDBOX_MAX_PATTERN_BYTES
        )));
    }
    validate_mask_char(&regex.key, &regex.mask_default)
}

fn read_all_from_reader(reader: &FsFileReader, max_bytes: usize) -> io::Result<Vec<u8>> {
    let expected = usize::try_from(reader.len()).unwrap_or(usize::MAX);
    if expected > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("dictionary size {expected} exceeds limit {max_bytes}"),
        ));
    }
    let mut out = Vec::with_capacity(expected);
    let mut offset = 0u64;
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read_at(offset, &mut chunk)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("dictionary exceeded maximum size of {max_bytes} bytes while reading"),
            ));
        }
        out.extend_from_slice(&chunk[..n]);
        offset = offset.saturating_add(n as u64);
    }
    Ok(out)
}

/// Safely loads and parses UTF-8 newline-delimited dictionary entries directly from an
/// `O_NOFOLLOW | O_NONBLOCK` regular-file descriptor without reopening by path (zero TOCTOU).
fn load_sandbox_dictionary_entries(
    key: &str,
    raw_path: &str,
    config_dir: &Path,
) -> Result<Vec<String>, AppError> {
    if raw_path.trim().is_empty() || raw_path.contains('\0') {
        return Err(AppError::InvalidInput(format!(
            "user dictionary '{key}' path is invalid"
        )));
    }
    let p = Path::new(raw_path);
    if !p.is_absolute() && p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::InvalidInput(format!(
            "user dictionary '{key}' relative path must not contain '..'"
        )));
    }
    let candidate: PathBuf = if p.is_absolute() {
        p.to_path_buf()
    } else {
        config_dir.join(p)
    };
    let reader = open_sandbox_regular_file(&candidate, MAX_USER_DICTIONARY_FILE_BYTES as u64)?;
    if !p.is_absolute() {
        let canonical_base = fs::canonicalize(config_dir)?;
        let canonical_file = fs::canonicalize(&candidate)?;
        if !canonical_file.starts_with(&canonical_base) {
            return Err(AppError::InvalidInput(format!(
                "user dictionary '{key}' path '{raw_path}' escapes workspace config_dir"
            )));
        }
    }

    let bytes = read_all_from_reader(&reader, MAX_USER_DICTIONARY_FILE_BYTES)?;
    let content = String::from_utf8(bytes).map_err(|err| {
        AppError::InvalidInput(format!(
            "user dictionary '{key}' file is not valid UTF-8: {err}"
        ))
    })?;
    let text = content.strip_prefix('\u{FEFF}').unwrap_or(&content);

    let max_entry_bytes = MAX_USER_DICTIONARY_ENTRY_BYTES.min(SANDBOX_MAX_PATTERN_BYTES);
    let mut entries = Vec::new();
    for (line_idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.len() > max_entry_bytes {
            return Err(AppError::InvalidInput(format!(
                "user dictionary '{key}' line {} length {} exceeds max {max_entry_bytes} bytes",
                line_idx + 1,
                trimmed.len()
            )));
        }
        entries.push(trimmed.to_owned());
        if entries.len() > MAX_USER_DICTIONARY_ENTRIES {
            return Err(AppError::InvalidInput(format!(
                "user dictionary '{key}' exceeds maximum of {MAX_USER_DICTIONARY_ENTRIES} non-empty entries"
            )));
        }
    }
    if entries.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "user dictionary '{key}' file contains no non-empty entries"
        )));
    }
    Ok(entries)
}

fn resolve_sandbox_dictionary_rule(
    dict: &UserDictionaryConfig,
    config_dir: &Path,
) -> Result<UserDictionaryRule, AppError> {
    if dict.key.trim().is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "user_dictionaries.key must not be empty",
        )));
    }
    validate_mask_char(&dict.key, &dict.mask_default)?;
    let entries = match (&dict.entries, &dict.path) {
        (Some(_), Some(_)) => {
            return Err(AppError::InvalidInput(format!(
                "user dictionary '{}' cannot specify both 'entries' and 'path'",
                dict.key
            )));
        }
        (None, None) => {
            return Err(AppError::InvalidInput(format!(
                "user dictionary '{}' must specify either 'entries' or 'path'",
                dict.key
            )));
        }
        (Some(inline), None) => {
            if inline.is_empty() {
                return Err(AppError::InvalidInput(format!(
                    "user dictionary '{}' entries must be non-empty",
                    dict.key
                )));
            }
            if inline.len() > MAX_USER_DICTIONARY_ENTRIES {
                return Err(AppError::InvalidInput(format!(
                    "user dictionary '{}' has {} entries (max {MAX_USER_DICTIONARY_ENTRIES})",
                    dict.key,
                    inline.len()
                )));
            }
            let max_entry_bytes = MAX_USER_DICTIONARY_ENTRY_BYTES.min(SANDBOX_MAX_PATTERN_BYTES);
            for (idx, entry) in inline.iter().enumerate() {
                if entry.is_empty() {
                    return Err(AppError::InvalidInput(format!(
                        "user dictionary '{}' entry[{idx}] must not be empty",
                        dict.key
                    )));
                }
                if entry.len() > max_entry_bytes {
                    return Err(AppError::InvalidInput(format!(
                        "user dictionary '{}' entry[{idx}] length {} exceeds sandbox limit {max_entry_bytes} bytes",
                        dict.key,
                        entry.len()
                    )));
                }
            }
            inline.clone()
        }
        (None, Some(raw_path)) => load_sandbox_dictionary_entries(&dict.key, raw_path, config_dir)?,
    };
    Ok(UserDictionaryRule {
        key: dict.key.clone(),
        entries,
        severity: dict.severity,
        boundary_mode: dict.boundary_mode.into(),
        case_insensitive: dict.case_insensitive,
        mask_default: dict.mask_default,
    })
}

/// Expands `profile.enabled_rule_groups` and materializes all active file-backed
/// `user_dictionaries` (from both the profile and its rule groups) using `O_NOFOLLOW | O_NONBLOCK`
/// descriptors so downstream plan compilation never reopens dictionary files by path.
fn materialize_sandbox_profile_for_file(
    profile: &ScanProfileConfig,
    store: &WorkspaceStore,
) -> Result<ScanProfileConfig, AppError> {
    let mut materialized = profile.clone();
    if !materialized.enabled_rule_groups.is_empty() {
        let group_ids = std::mem::take(&mut materialized.enabled_rule_groups);
        for group_id in group_ids {
            let group = store.load_rule_group(&group_id)?;
            materialized.user_signatures.extend(group.signatures);
            materialized.user_regexes.extend(group.regexes);
            materialized.user_dictionaries.extend(group.dictionaries);
        }
    }

    let config_dir = store.paths().config_dir();
    let user_dicts_disabled = materialized
        .disabled_categories
        .iter()
        .any(|c| c == "user_dictionary");
    if !user_dicts_disabled {
        for dict in &mut materialized.user_dictionaries {
            if !dict.enabled
                || materialized
                    .min_severity
                    .is_some_and(|min| dict.severity < min)
            {
                continue;
            }
            if let Some(ref raw_path) = dict.path {
                let entries = load_sandbox_dictionary_entries(&dict.key, raw_path, config_dir)?;
                dict.entries = Some(entries);
                dict.path = None;
            }
        }
    }
    Ok(materialized)
}

fn validate_unsaved_profile_dictionaries(
    dictionaries: &[UserDictionaryConfig],
) -> Result<(), AppError> {
    for dict in dictionaries {
        if dict.key.trim().is_empty() {
            return Err(AppError::InvalidInput(String::from(
                "profile user_dictionaries.key must not be empty",
            )));
        }
        validate_mask_char(&dict.key, &dict.mask_default)?;
        match (&dict.entries, &dict.path) {
            (Some(_), Some(_)) => {
                return Err(AppError::InvalidInput(format!(
                    "user dictionary '{}' cannot specify both 'entries' and 'path'",
                    dict.key
                )));
            }
            (None, None) => {
                return Err(AppError::InvalidInput(format!(
                    "user dictionary '{}' must specify either 'entries' or 'path'",
                    dict.key
                )));
            }
            (Some(entries), None) => {
                if entries.is_empty() {
                    return Err(AppError::InvalidInput(format!(
                        "user dictionary '{}' entries must be non-empty",
                        dict.key
                    )));
                }
                if entries.len() > MAX_USER_DICTIONARY_ENTRIES {
                    return Err(AppError::InvalidInput(format!(
                        "user dictionary '{}' has {} entries (max {MAX_USER_DICTIONARY_ENTRIES})",
                        dict.key,
                        entries.len()
                    )));
                }
                for (idx, entry) in entries.iter().enumerate() {
                    if entry.is_empty() {
                        return Err(AppError::InvalidInput(format!(
                            "user dictionary '{}' entry[{idx}] must not be empty",
                            dict.key
                        )));
                    }
                    if entry.len() > MAX_USER_DICTIONARY_ENTRY_BYTES {
                        return Err(AppError::InvalidInput(format!(
                            "user dictionary '{}' entry[{idx}] length {} exceeds max {MAX_USER_DICTIONARY_ENTRY_BYTES} bytes",
                            dict.key,
                            entry.len()
                        )));
                    }
                }
            }
            (None, Some(raw_path)) => {
                if raw_path.trim().is_empty() || raw_path.contains('\0') {
                    return Err(AppError::InvalidInput(format!(
                        "user dictionary '{}' path is invalid",
                        dict.key
                    )));
                }
                let p = Path::new(raw_path);
                if !p.is_absolute() && p.components().any(|c| matches!(c, Component::ParentDir)) {
                    return Err(AppError::InvalidInput(format!(
                        "user dictionary '{}' relative path must not contain '..'",
                        dict.key
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_unsaved_profile(profile: &ScanProfileConfig) -> Result<(), AppError> {
    if profile.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(AppError::InvalidInput(format!(
            "unsupported profile schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
            profile.schema_version
        )));
    }
    if profile.id.trim().is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "profile.id must not be empty",
        )));
    }
    if let Some(ref name) = profile.name {
        if name.trim().is_empty() {
            return Err(AppError::InvalidInput(String::from(
                "profile.name must not be empty when specified",
            )));
        }
        if name.len() > MAX_PROFILE_NAME_LEN {
            return Err(AppError::InvalidInput(format!(
                "profile.name length {} exceeds max {MAX_PROFILE_NAME_LEN} bytes",
                name.len()
            )));
        }
        if name.contains('\0') || name.chars().any(char::is_control) {
            return Err(AppError::InvalidInput(String::from(
                "profile.name must not contain NUL or control characters",
            )));
        }
    }
    if profile.enabled_rule_groups.len() > MAX_RULE_GROUPS {
        return Err(AppError::InvalidInput(format!(
            "profile.enabled_rule_groups has {} entries (max {MAX_RULE_GROUPS})",
            profile.enabled_rule_groups.len()
        )));
    }
    let mut seen_groups = BTreeSet::new();
    for group_id in &profile.enabled_rule_groups {
        validate_safe_id(group_id)?;
        if !seen_groups.insert(group_id.as_str()) {
            return Err(AppError::InvalidInput(format!(
                "duplicate rule group id '{group_id}' in profile.enabled_rule_groups"
            )));
        }
    }

    for sig in &profile.user_signatures {
        if sig.key.trim().is_empty() || sig.literal.is_empty() {
            return Err(AppError::InvalidInput(String::from(
                "profile user_signatures entries must have non-empty key and literal",
            )));
        }
        validate_mask_char(&sig.key, &sig.mask_default)?;
    }
    let user_regexes_disabled = profile
        .disabled_categories
        .iter()
        .any(|c| c == "user_regex");
    for regex in &profile.user_regexes {
        if regex.key.trim().is_empty() || regex.pattern.is_empty() {
            return Err(AppError::InvalidInput(String::from(
                "profile user_regexes entries must have non-empty key and pattern",
            )));
        }
        validate_mask_char(&regex.key, &regex.mask_default)?;
        let is_active = regex.enabled
            && !user_regexes_disabled
            && profile.min_severity.is_none_or(|min| regex.severity >= min);
        if !is_active {
            CompiledUserRegex::compile(regex.to_user_regex_rule()).map_err(|err| {
                AppError::InvalidInput(format!(
                    "profile user regex '{}' has invalid pattern syntax: {err}",
                    regex.key
                ))
            })?;
        }
    }
    validate_unsaved_profile_dictionaries(&profile.user_dictionaries)
}

fn open_sandbox_regular_file(
    file_path: &Path,
    max_file_bytes: u64,
) -> Result<FsFileReader, AppError> {
    let sym_meta = fs::symlink_metadata(file_path)?;
    let ft = sym_meta.file_type();
    if ft.is_symlink() {
        return Err(AppError::InvalidInput(String::from(
            "sandbox refuses symbolic links",
        )));
    }
    if !ft.is_file() {
        return Err(AppError::InvalidInput(String::from(
            "sandbox accepts regular files only (directories and special files are rejected)",
        )));
    }

    // Opens with `O_NOFOLLOW | O_NONBLOCK` on Unix and re-verifies `file.metadata()?.is_file()`
    // on the opened descriptor to eliminate symlink / FIFO TOCTOU races without `unsafe`.
    let reader = FsFileReader::open_nofollow(file_path).map_err(|err| match err {
        DataSourceError::Io(msg) => AppError::InvalidInput(format!(
            "sandbox refused to open file safely: {}",
            sanitize_error_or_detail_text(&msg)
        )),
        other => AppError::DataSource(other),
    })?;

    if reader.len() > max_file_bytes {
        return Err(AppError::InvalidInput(format!(
            "sandbox file size {} bytes exceeds maximum allowed {} bytes",
            reader.len(),
            max_file_bytes
        )));
    }

    Ok(reader)
}

fn finding_record_to_sandbox_finding(
    rec: FindingRecord,
    plan: &DetectionPlan,
) -> SandboxFileFinding {
    let detector_key = if rec.detector_key.is_empty() {
        plan.detector_key(rec.detector_id).unwrap_or("").to_owned()
    } else {
        rec.detector_key
    };
    let category = if let Some(resolved) = plan.detector(rec.detector_id) {
        resolved.detector.category.clone()
    } else if plan.user_signature(rec.detector_id).is_some() {
        String::from("user_signature")
    } else if plan.user_regex(rec.detector_id).is_some() {
        String::from("user_regex")
    } else if plan.user_dictionary(rec.detector_id).is_some() {
        String::from("user_dictionary")
    } else {
        String::from("unknown")
    };

    SandboxFileFinding {
        detector_key,
        category,
        severity: rec.severity,
        confidence_bps: rec.confidence_bp,
        locator: rec.locator,
        masked_preview: rec.masked_preview.as_str().to_owned(),
        masked_context: rec.sanitized_context,
        unverified: rec.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR),
    }
}

struct WallClockCancelGuard {
    done: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl WallClockCancelGuard {
    fn arm(
        deadline: Instant,
        timed_out: Arc<AtomicBool>,
        cancel: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let done_clone = Arc::clone(&done);
        let handle = thread::Builder::new()
            .name(String::from("ads-sandbox-timer"))
            .spawn(move || {
                let (lock, cvar) = &*done_clone;
                let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while !*guard {
                    let now = Instant::now();
                    if now >= deadline {
                        timed_out.store(true, Ordering::Release);
                        cancel.store(true, Ordering::Release);
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let (next, _) = cvar
                        .wait_timeout(guard, remaining)
                        .unwrap_or_else(PoisonError::into_inner);
                    guard = next;
                }
            })?;
        Ok(Self {
            done,
            handle: Some(handle),
        })
    }
}

impl Drop for WallClockCancelGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.done;
        {
            let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            *guard = true;
        }
        cvar.notify_one();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct DeadlineRandomAccessSource {
    inner: FsFileReader,
    deadline: Instant,
    timed_out: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
}

impl RandomAccessSource for DeadlineRandomAccessSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            self.timed_out.store(true, Ordering::Release);
            self.cancel.store(true, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "sandbox file test timed out",
            ));
        }
        self.inner.read_at(offset, buf)
    }
}

struct SingleFileDataSource {
    object: DiscoveredObject,
    source: Arc<DeadlineRandomAccessSource>,
}

impl DataSource for SingleFileDataSource {
    fn source_id(&self) -> &'static str {
        "sandbox"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        if cancel() || Instant::now() >= self.source.deadline {
            self.source.timed_out.store(true, Ordering::Release);
            self.source.cancel.store(true, Ordering::Release);
            return Err(DataSourceError::Cancelled);
        }
        let _ = emit(DiscoveryEvent::Object(self.object.clone()));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        if Instant::now() >= self.source.deadline {
            self.source.timed_out.store(true, Ordering::Release);
            self.source.cancel.store(true, Ordering::Release);
            return Err(DataSourceError::Cancelled);
        }
        Ok(OpenedObject::RandomAccess(
            Arc::clone(&self.source) as Arc<dyn RandomAccessSource>
        ))
    }
}

#[derive(Default)]
struct SandboxSinkState {
    findings: Vec<FindingRecord>,
    truncated: bool,
    summary: Option<ObjectScanSummary>,
}

struct SandboxResultSink {
    telemetry: Arc<TelemetryTracker>,
    deadline: Instant,
    timed_out: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    state: Arc<Mutex<SandboxSinkState>>,
}

impl SandboxResultSink {
    fn new(
        telemetry: Arc<TelemetryTracker>,
        deadline: Instant,
        timed_out: Arc<AtomicBool>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Self {
            telemetry,
            deadline,
            timed_out,
            cancel,
            state: Arc::new(Mutex::new(SandboxSinkState::default())),
        }
    }

    fn take_results(&self) -> (Vec<FindingRecord>, bool, Option<ObjectScanSummary>) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (
            std::mem::take(&mut guard.findings),
            guard.truncated,
            guard.summary.take(),
        )
    }
}

struct SandboxWorkerWriter {
    deadline: Instant,
    timed_out: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    state: Arc<Mutex<SandboxSinkState>>,
}

impl WorkerResultWriter for SandboxWorkerWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        if Instant::now() >= self.deadline {
            self.timed_out.store(true, Ordering::Release);
            self.cancel.store(true, Ordering::Release);
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for finding in batch.findings {
            if guard.findings.len() < SANDBOX_MAX_MATCHES {
                guard.findings.push(finding);
            } else {
                guard.truncated = true;
            }
        }
        if let Some(last_summary) = batch.object_summaries.into_iter().last() {
            guard.summary = Some(last_summary);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

impl ResultSink for SandboxResultSink {
    fn open_worker_writer(
        &self,
        _worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        Ok(Box::new(SandboxWorkerWriter {
            deadline: self.deadline,
            timed_out: Arc::clone(&self.timed_out),
            cancel: Arc::clone(&self.cancel),
            state: Arc::clone(&self.state),
        }))
    }

    fn report_plugin_fault(&self, _fault: PluginFaultSummary) -> Result<(), SinkError> {
        Ok(())
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.telemetry.snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        let snapshot = self.telemetry.snapshot();
        Ok(ScanSummary {
            stats: snapshot.stats,
            affected_objects: 0,
            clean_objects: 0,
            skipped_objects: 0,
            skipped_by_reason: std::collections::BTreeMap::new(),
            errored_objects: 0,
            total_occurrences: 0,
            plugin_faults: Vec::new(),
            byte_progress_ratio: snapshot.byte_progress_ratio,
            hybrid_gave_up_count: 0,
        })
    }

    fn close(&self) {}
}

// ---------------------------------------------------------------------------
// Privacy-preserving MaskAllFindings text context helper for single-rule test
// ---------------------------------------------------------------------------

#[inline]
fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[inline]
fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn compute_char_window(
    text: &str,
    target_start: usize,
    target_end: usize,
    radius_chars: usize,
) -> (usize, usize) {
    let t_start = floor_char_boundary(text, target_start);
    let t_end = ceil_char_boundary(text, target_end).max(t_start);
    let bounded_radius = radius_chars.min(MAX_STORED_CONTEXT_BYTES);

    let win_start = if bounded_radius == 0 {
        t_start
    } else {
        text[..t_start]
            .char_indices()
            .rev()
            .nth(bounded_radius - 1)
            .map_or(0, |(idx, _)| idx)
    };
    let win_end = if bounded_radius == 0 {
        t_end
    } else {
        text[t_end..]
            .char_indices()
            .nth(bounded_radius)
            .map_or(text.len(), |(idx, _)| t_end + idx)
    };
    (win_start, win_end)
}

#[allow(clippy::too_many_arguments)]
fn apply_masked_span(
    text: &str,
    win_start: usize,
    win_end: usize,
    span_start: usize,
    span_end: usize,
    mask_cfg: &MaskConfig,
    detector_key: &str,
    char_byte_starts: &[usize],
    out_chars: &mut [char],
    is_masked: &mut [bool],
    label_spans: &mut Vec<(usize, usize, String)>,
) {
    let s = floor_char_boundary(text, span_start);
    let e = ceil_char_boundary(text, span_end);
    if s >= e || s >= win_end || e <= win_start {
        return;
    }

    let full_raw = &text[s..e];
    let full_masked = mask_str_with_label(full_raw, mask_cfg, detector_key);

    if mask_cfg.strategy != MaskStrategy::RedactLabel
        && full_raw.chars().count() == full_masked.chars().count()
    {
        for ((rel_b, raw_ch), m_ch) in full_raw.char_indices().zip(full_masked.chars()) {
            let abs_b = s + rel_b;
            if abs_b >= win_start
                && abs_b < win_end
                && let Ok(idx) = char_byte_starts.binary_search(&abs_b)
                && !is_masked[idx]
            {
                out_chars[idx] = m_ch;
                if m_ch != raw_ch {
                    is_masked[idx] = true;
                }
            }
        }
    } else {
        let start_idx = char_byte_starts.partition_point(|&b| b < s);
        let end_idx = char_byte_starts.partition_point(|&b| b < e);
        let unclipped = s >= win_start && e <= win_end;
        if mask_cfg.strategy == MaskStrategy::RedactLabel
            && unclipped
            && start_idx < end_idx
            && !is_masked[start_idx..end_idx].iter().any(|&m| m)
        {
            out_chars[start_idx..end_idx].fill(mask_cfg.mask_char);
            is_masked[start_idx..end_idx].fill(true);
            label_spans.push((start_idx, end_idx, full_masked));
        } else {
            for idx in start_idx..end_idx {
                if !is_masked[idx] {
                    out_chars[idx] = mask_cfg.mask_char;
                    is_masked[idx] = true;
                }
            }
        }
    }
}

fn expand_label_spans(
    out_chars: &[char],
    mut label_spans: Vec<(usize, usize, String)>,
    orig_target_start: usize,
    orig_target_end: usize,
) -> (Vec<char>, usize, usize) {
    label_spans.sort_by_key(|(start, _, _)| *start);
    let mut final_chars = Vec::with_capacity(out_chars.len());
    let mut pos = 0usize;
    let mut target_start = None;
    let mut target_end = None;

    for (ls, le, label) in label_spans {
        let out_before = final_chars.len();
        if target_start.is_none() && orig_target_start <= ls {
            target_start = Some(out_before + (orig_target_start - pos));
        }
        if target_end.is_none() && orig_target_end <= ls {
            target_end = Some(out_before + (orig_target_end - pos));
        }
        final_chars.extend_from_slice(&out_chars[pos..ls]);
        let l_start = final_chars.len();
        final_chars.extend(label.chars());
        let l_end = final_chars.len();
        if target_start.is_none() && orig_target_start < le {
            target_start = Some(l_start);
        }
        if target_end.is_none() && orig_target_end <= le {
            target_end = Some(l_end);
        }
        pos = le;
    }

    if target_start.is_none() {
        target_start = Some(final_chars.len() + orig_target_start.saturating_sub(pos));
    }
    if target_end.is_none() {
        target_end = Some(final_chars.len() + orig_target_end.saturating_sub(pos));
    }
    final_chars.extend_from_slice(&out_chars[pos..]);

    let ts = target_start.unwrap_or(0);
    let te = target_end.unwrap_or(ts).max(ts);
    (final_chars, ts, te)
}

fn truncate_masked_chars_to_budget(
    masked_chars: &[char],
    target_char_start: usize,
    target_char_end: usize,
    max_bytes: usize,
) -> String {
    let total_bytes: usize = masked_chars.iter().map(|c| c.len_utf8()).sum();
    if total_bytes <= max_bytes {
        return masked_chars.iter().collect();
    }

    let target_slice = &masked_chars[target_char_start..target_char_end];
    let target_bytes: usize = target_slice.iter().map(|c| c.len_utf8()).sum();
    if target_bytes > max_bytes {
        let mut out = String::with_capacity(max_bytes);
        let mut used = 0usize;
        for &ch in target_slice {
            let w = ch.len_utf8();
            if used + w > max_bytes {
                break;
            }
            out.push(ch);
            used += w;
        }
        return out;
    }

    let surrounding_budget = max_bytes - target_bytes;
    let right_total_bytes: usize = masked_chars[target_char_end..]
        .iter()
        .map(|c| c.len_utf8())
        .sum();
    let left_alloc =
        (surrounding_budget / 2).max(surrounding_budget.saturating_sub(right_total_bytes));

    let mut start_idx = target_char_start;
    let mut left_bytes = 0usize;
    while start_idx > 0 {
        let w = masked_chars[start_idx - 1].len_utf8();
        if left_bytes + w > left_alloc {
            break;
        }
        start_idx -= 1;
        left_bytes += w;
    }

    let right_alloc = surrounding_budget.saturating_sub(left_bytes);
    let mut end_idx = target_char_end;
    let mut right_bytes = 0usize;
    while end_idx < masked_chars.len() {
        let w = masked_chars[end_idx].len_utf8();
        if right_bytes + w > right_alloc {
            break;
        }
        end_idx += 1;
        right_bytes += w;
    }

    masked_chars[start_idx..end_idx].iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn build_masked_text_context(
    text: &str,
    target_start: usize,
    target_end: usize,
    all_spans: &[(usize, usize)],
    max_span_len: usize,
    mask_cfg: &MaskConfig,
    detector_key: &str,
    radius_chars: usize,
) -> String {
    let t_start = floor_char_boundary(text, target_start);
    let t_end = ceil_char_boundary(text, target_end).max(t_start);
    let (win_start, win_end) = compute_char_window(text, t_start, t_end, radius_chars);

    let window_str = &text[win_start..win_end];
    let mut char_byte_starts = Vec::new();
    let mut out_chars = Vec::new();
    for (rel_idx, ch) in window_str.char_indices() {
        char_byte_starts.push(win_start + rel_idx);
        out_chars.push(ch);
    }
    let mut is_masked = vec![false; out_chars.len()];
    let mut label_spans = Vec::new();

    apply_masked_span(
        text,
        win_start,
        win_end,
        t_start,
        t_end,
        mask_cfg,
        detector_key,
        &char_byte_starts,
        &mut out_chars,
        &mut is_masked,
        &mut label_spans,
    );

    // Mask every overlapping or neighboring finding in the window (`MaskAllFindings`).
    // `all_spans` is sorted by `(start, end)` ascending with maximum span length `max_span_len`.
    let end_limit = all_spans.partition_point(|&(s, _)| s < win_end);
    let start_limit = all_spans
        .partition_point(|&(s, _)| s.saturating_add(max_span_len) <= win_start)
        .min(end_limit);
    for &(span_start, span_end) in &all_spans[start_limit..end_limit] {
        if span_end > win_start {
            apply_masked_span(
                text,
                win_start,
                win_end,
                span_start,
                span_end,
                mask_cfg,
                detector_key,
                &char_byte_starts,
                &mut out_chars,
                &mut is_masked,
                &mut label_spans,
            );
        }
    }

    let orig_target_start = char_byte_starts.partition_point(|&b| b < t_start);
    let orig_target_end = char_byte_starts.partition_point(|&b| b < t_end);
    if label_spans.is_empty() {
        truncate_masked_chars_to_budget(
            &out_chars,
            orig_target_start,
            orig_target_end,
            MAX_STORED_CONTEXT_BYTES,
        )
    } else {
        let (final_chars, target_char_start, target_char_end) =
            expand_label_spans(&out_chars, label_spans, orig_target_start, orig_target_end);
        truncate_masked_chars_to_budget(
            &final_chars,
            target_char_start,
            target_char_end,
            MAX_STORED_CONTEXT_BYTES,
        )
    }
}
