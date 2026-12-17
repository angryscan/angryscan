use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Command;

const REQUIRED_WIT_FRAGMENTS: &[&str] = &[
    "package ads:plugin@1.1.0;",
    "external-llr: option<f64>",
    "record probe-info",
    "record probe-result",
    "supported: bool",
    "confidence: u8",
    "variant locator-segment-dto",
    "record child-stream-meta",
    "record record-field-dto",
    "variant extractor-event",
    "chunk(list<u8>)",
    "locator-push(",
    "locator-pop",
    "child-stream(",
    "record-batch(",
    "escalate(",
    "skipped(",
    "progress(",
    "read: func(source-id: u64, max-bytes: u32) -> result<option<list<u8>>, plugin-error>;",
    "read-at: func(source-id: u64, offset: u64, max-bytes: u32) -> result<option<list<u8>>, plugin-error>;",
    "probe: func(info: probe-info) -> result<probe-result, plugin-error>;",
    "open-stream: func(source-id: u64, mime: string, size-hint: option<u64>) -> result<u64, plugin-error>;",
    "next-chunk: func(handle: u64, max-bytes: u32) -> result<option<list<u8>>, plugin-error>;",
    "next-event: func(handle: u64, max-bytes: u32) -> result<option<extractor-event>, plugin-error>;",
    "close-stream: func(handle: u64);",
    "world validator-plugin",
    "world analyzer-plugin",
    "world extractor-plugin {",
];

#[test]
fn wit_contract_v1_1_0_validates_and_exposes_expected_interfaces_and_worlds() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wit_dir = manifest_dir.join("../../spec/wit");

    let raw_wit =
        std::fs::read_to_string(wit_dir.join("ads-plugin.wit")).expect("read ads-plugin.wit");

    let assert_wit_fragments = |text: &str| {
        for fragment in REQUIRED_WIT_FRAGMENTS {
            assert!(text.contains(fragment), "missing WIT fragment: {fragment}");
        }
        assert!(
            !text.contains("extractor-plugin@1.1.0"),
            "world extractor-plugin must not have @1.1.0 suffix"
        );
    };

    assert_wit_fragments(&raw_wit);

    match Command::new("wasm-tools")
        .args(["component", "wit"])
        .arg(&wit_dir)
        .output()
    {
        Ok(output) => {
            assert!(
                output.status.success(),
                "wasm-tools component wit failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let resolved = String::from_utf8(output.stdout).expect("valid utf8 wit output");
            assert_wit_fragments(&resolved);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // `wasm-tools` is validated in the dedicated Normative Contracts CI job.
        }
        Err(err) => panic!("invoke wasm-tools component wit: {err:?}"),
    }
}

const REQUIRED_WIT_V1_2_FRAGMENTS: &[&str] = &[
    "package ads:plugin@1.2.0;",
    "record extractor-capabilities",
    "requires-random-access: bool",
    "supports-reveal-resolve: bool",
    "record extract-context",
    "variant offset-map",
    "record extract-outcome",
    "completed(extract-outcome)",
    "escalate(escalate-info)",
    "skipped(string)",
    "record progress-info",
    "record resolved-locator-text",
    "child-open(",
    "child-chunk(",
    "child-finish(",
    "child-abort(",
    "total-len: func(source-id: u64) -> option<u64>;",
    "is-random-access: func(source-id: u64) -> bool;",
    "capabilities: func() -> result<extractor-capabilities, plugin-error>;",
    "open-stream: func(source-id: u64, ctx: extract-context) -> result<u64, plugin-error>;",
    "resolve-locator-text: func(source-id: u64, segments: list<locator-segment-dto>) -> result<option<resolved-locator-text>, plugin-error>;",
    "resolve-archive-entry: func(source-id: u64, entry-path: string) -> result<option<u64>, plugin-error>;",
    "world validator-plugin",
    "world analyzer-plugin",
    "world extractor-plugin {",
];

#[test]
fn wit_contract_v1_2_0_validates_and_exposes_expected_interfaces_and_worlds() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wit_dir = manifest_dir.join("../../spec/wit-v1_2");

    let raw_wit =
        std::fs::read_to_string(wit_dir.join("ads-plugin.wit")).expect("read v1.2 ads-plugin.wit");

    let assert_v1_2_invariants = |text: &str, label: &str| {
        for fragment in REQUIRED_WIT_V1_2_FRAGMENTS {
            assert!(
                text.contains(fragment),
                "missing {label} v1.2 WIT fragment: {fragment}"
            );
        }
        assert!(
            !text.contains("record completed-outcome"),
            "{label} v1.2 WIT must not define duplicate `record completed-outcome`"
        );
        assert!(
            !text.contains("variant extract-outcome"),
            "{label} v1.2 WIT must not define duplicate `variant extract-outcome`"
        );
    };

    assert_v1_2_invariants(&raw_wit, "raw");

    match Command::new("wasm-tools")
        .args(["component", "wit"])
        .arg(&wit_dir)
        .output()
    {
        Ok(output) => {
            assert!(
                output.status.success(),
                "wasm-tools component wit v1.2 failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let resolved = String::from_utf8(output.stdout).expect("valid utf8 wit output");
            assert_v1_2_invariants(&resolved, "resolved");
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => panic!("invoke wasm-tools component wit v1.2: {err:?}"),
    }
}
