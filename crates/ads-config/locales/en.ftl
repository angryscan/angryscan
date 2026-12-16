# Angry Data Scanner — English localization resources

# CLI warnings, summaries, hints, and errors
cli-warning-untrusted-pack = Warning: loaded untrusted pack '{ $pack_id }' from { $path } (key_id: { $key_id }).
cli-summary-title = Scan Summary
cli-summary-scan-id = Scan ID
cli-summary-status = Status
cli-summary-objects-total = Total objects
cli-summary-objects-affected = Affected objects
cli-summary-objects-clean = Clean objects
cli-summary-objects-skipped = Skipped objects
cli-summary-objects-errored = Errored objects
cli-summary-findings-total = Total findings
cli-summary-distinct-values = Distinct values
cli-summary-duration = Duration
cli-hint-resume-scan = This scan is paused; resume it with --resume <SCAN_ULID> or export without --group-by value.
cli-hint-reveal-on-export = Raw values were not persisted in this scan; pass --reveal-on-export with an accessible master key to re-extract them.
cli-hint-allow-break-signatures = Document has an OOXML digital signature; pass --allow-break-signatures to strip signatures and proceed with masking.
cli-hint-stream-export-post-scan = Streaming output supports only jsonl, csv, and sarif; use `angryscan export` after the scan for html or xlsx.
cli-error-config-invalid = Configuration error: { $reason }
cli-error-pack-untrusted = Untrusted pack rejected at { $path }: unknown Ed25519 signing key (pass --allow-untrusted-packs to override in dev mode).
cli-error-pack-invalid-signature = Pack signature verification failed at { $path }: invalid Ed25519 signature.
cli-error-no-packs-found = No .adspack files were found in configured pack locations.
cli-error-missing-passphrase = Passphrase key provider requires a runtime passphrase.
cli-error-workspace-init = Failed to initialize workspace: { $reason }
cli-error-credential-required = Credential required: { $reason }
cli-error-plaintext-secret = Plaintext secret rejected: { $reason }
cli-error-ephemeral-vault = Secret vault mutations in secrets/vault.enc are forbidden when using an ephemeral key.
cli-error-vault-key-mismatch = Master key mismatch for secrets/vault.enc; configure the matching master key or rotate the vault.
cli-error-secret-not-found = Secret '{ $key }' was not found in secrets/vault.enc.
cli-error-connection-not-found = Connection profile '{ $id }' was not found.
cli-error-connector-not-installed = Connector '{ $plugin_id }' required by connection '{ $connection_id }' is not installed.

# Scan lifecycle statuses
scan-status-running = Running
scan-status-paused = Paused
scan-status-interrupted = Interrupted
scan-status-completed = Completed
scan-status-cancelled = Cancelled
scan-status-failed = Failed

# Object statuses
object-status-affected = Affected
object-status-clean = Clean
object-status-skipped = Skipped
object-status-errored = Errored

# Severity levels
severity-low = Low
severity-medium = Medium
severity-high = High
severity-critical = Critical

# Report metadata and XLSX sheets
report-title = Angry Data Scanner Report
report-scan-ulid = Scan ULID
report-generated-at = Generated At
report-scan-profile = Scan Profile
report-read-plan = Read Plan
report-sheet-summary = Summary
report-sheet-affected-objects = Affected Objects
report-sheet-distinct-values = Distinct Values
report-sheet-findings = Findings
report-distinct-paused-note = Distinct values are unavailable because the scan is paused and distinct partitions are not finalized. Run --resume to complete the scan.

# Report table column headers
report-col-object = Object
report-col-object-id = Object ID
report-col-format = Format
report-col-detector = Detector
report-col-detector-key = Detector Key
report-col-category = Category
report-col-jurisdiction = Jurisdiction
report-col-severity = Severity
report-col-count = Count
report-col-preview = Preview
report-col-value = Value
report-col-status = Status
report-col-locator = Locator
report-col-path = Path
report-col-encoding = Encoding
report-col-reveal-status = Reveal Status
report-col-value-hmac = Value HMAC

# HTML report KPI cards
report-kpi-total-objects = Total Objects
report-kpi-affected-objects = Affected Objects
report-kpi-clean-objects = Clean Objects
report-kpi-skipped-objects = Skipped Objects
report-kpi-errored-objects = Errored Objects
report-kpi-total-findings = Total Findings
report-kpi-distinct-values = Distinct Values
