#![allow(clippy::too_many_lines)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use ads_app::{TrustConfig, WorkspaceStore};
use serde_json::Value;
use tempfile::TempDir;

fn angryscan_bin() -> &'static str {
    env!("CARGO_BIN_EXE_angryscan")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(angryscan_bin())
        .args(args)
        .output()
        .expect("failed to execute angryscan binary")
}

fn run_cli_with_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(angryscan_bin());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("failed to execute angryscan binary")
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

const INN_YAML: &str = r#"key: "ru.inn.12"
version: "1.0.0"
severity: "high"
category: "pii"
jurisdiction: "ru"
tags: ["tax", "id"]
pattern: '\d{12}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - WeightedMod:
      weights: [7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0, 0]
      modulus: 11
      secondary_mod: 10
      check_digit_index: 10
  - WeightedMod:
      weights: [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0]
      modulus: 11
      secondary_mod: 10
      check_digit_index: 11
scoring:
  prior: -1.5
  report_threshold: 0.70
  high_recall_threshold: 0.35
  pattern_llr: 1.0
  full_cell_llr: 3.8
  field_weights:
    inn: 4.5
  field_token_weights:
    inn: 4.5
    timestamp: -6.0
  context_weights:
    инн: 4.5
  left_ctx: 48
  right_ctx: 48
mask_default:
  strategy: "KeepLast"
  keep_first: 0
  keep_last: 4
  mask_char: "*"
tests:
  tp:
    - text: "500100732259"
      field: "inn"
    - text: "инн 500100732259"
  fp:
    - text: "500100732250"
    - text: "500100732259"
      field: "order_timestamp"
"#;

fn setup_inn_workspace(tmp: &Path) -> PathBuf {
    let src_dir = tmp.join("src_inn");
    write_file(
        &src_dir.join("pack.toml"),
        b"pack_id = \"ads.inn\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(&src_dir.join("detectors/det.yaml"), INN_YAML.as_bytes());
    write_file(
        &src_dir.join("locales/en.ftl"),
        b"detector-ru-inn-12-name = INN\ndetector-ru-inn-12-description = INN\n",
    );
    write_file(
        &src_dir.join("locales/ru.ftl"),
        b"detector-ru-inn-12-name = INN\ndetector-ru-inn-12-description = INN\n",
    );

    let sk_path = tmp.join("inn.key");
    let pk_path = tmp.join("inn.pub");
    let keygen = run_cli(&[
        "pack",
        "keygen",
        "--signing-key-out",
        sk_path.to_str().unwrap(),
        "--pubkey-out",
        pk_path.to_str().unwrap(),
    ]);
    assert!(keygen.status.success());

    let pack_path = tmp.join("inn.adspack");
    let build = run_cli(&[
        "pack",
        "build",
        "--dir",
        src_dir.to_str().unwrap(),
        "--out",
        pack_path.to_str().unwrap(),
        "--signing-key",
        sk_path.to_str().unwrap(),
    ]);
    assert!(build.status.success());

    let pubkey_hex = fs::read_to_string(&pk_path).unwrap().trim().to_owned();
    let ws = tmp.join("ws");
    let init = run_cli(&["--workspace", ws.to_str().unwrap(), "config", "init"]);
    assert!(init.status.success());
    fs::copy(&pack_path, ws.join("packs/inn.adspack")).unwrap();

    WorkspaceStore::portable(&ws)
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![pubkey_hex],
        })
        .unwrap();

    ws
}

#[cfg(unix)]
#[test]
fn non_interactive_exit_code_precedence_and_zero_leak_audit() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let ws = setup_inn_workspace(tmp.path());

    // Directory 1: High finding + unreadable file (PermissionDenied)
    let dir1 = tmp.path().join("dir1_high_and_err");
    let raw_inn = "500100732259";
    write_file(&dir1.join("hit.txt"), format!("ИНН {raw_inn}\n").as_bytes());
    let locked1 = dir1.join("locked.txt");
    write_file(&locked1, b"locked content");
    fs::set_permissions(&locked1, fs::Permissions::from_mode(0o000)).unwrap();

    if fs::read(&locked1).is_ok() {
        // Running as root bypasses chmod 000; skip permission-denied portion.
        let _ = fs::set_permissions(&locked1, fs::Permissions::from_mode(0o644));
        return;
    }

    let out1 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--quiet",
        "--json",
        "scan",
        dir1.to_str().unwrap(),
        "--fail-on",
        "high",
        "--strict-errors",
    ]);
    assert_eq!(out1.status.code(), Some(2), "2 > 3 precedence violated");
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(
        !stdout1.contains("\x1b["),
        "stdout contained ANSI: {stdout1}"
    );
    assert!(
        !stderr1.contains("\x1b["),
        "stderr contained ANSI: {stderr1}"
    );
    assert!(
        !stderr1.contains('\r'),
        "stderr contained CR in non-TTY/--quiet"
    );
    assert!(!stdout1.contains("value_hmac"), "stdout leaked value_hmac");
    assert!(!stderr1.contains("value_hmac"), "stderr leaked value_hmac");
    assert!(!stdout1.contains(raw_inn), "stdout leaked raw PII");
    assert!(!stderr1.contains(raw_inn), "stderr leaked raw PII");

    let json1: Value = serde_json::from_str(&stdout1).expect("valid JSON on stdout");
    assert_eq!(json1["affected_objects"], 1);
    assert_eq!(json1["errored_objects"], 1);

    // Directory 2: 1 clean readable file + 1 unreadable file, 0 findings
    let dir2 = tmp.path().join("dir2_clean_and_err");
    write_file(&dir2.join("clean.txt"), b"hello world without pii\n");
    let locked2 = dir2.join("locked.txt");
    write_file(&locked2, b"locked content");
    fs::set_permissions(&locked2, fs::Permissions::from_mode(0o000)).unwrap();

    let strict_3 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        dir2.to_str().unwrap(),
        "--strict-errors",
    ]);
    assert_eq!(strict_3.status.code(), Some(3));
    let json_3: Value = serde_json::from_slice(&strict_3.stdout).unwrap();
    assert_eq!(json_3["clean_objects"], 1);
    assert_eq!(json_3["errored_objects"], 1);

    let no_strict_0 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        dir2.to_str().unwrap(),
    ]);
    assert_eq!(no_strict_0.status.code(), Some(0));
    let json_0: Value = serde_json::from_slice(&no_strict_0.stdout).unwrap();
    assert_eq!(json_0["clean_objects"], 1);
    assert_eq!(json_0["errored_objects"], 1);

    let _ = fs::set_permissions(&locked1, fs::Permissions::from_mode(0o644));
    let _ = fs::set_permissions(&locked2, fs::Permissions::from_mode(0o644));
}

#[test]
fn external_job_with_no_color_emits_zero_ansi() {
    let tmp = TempDir::new().unwrap();
    let ws = setup_inn_workspace(tmp.path());

    let data_dir = tmp.path().join("job_data");
    write_file(&data_dir.join("clean.txt"), b"just plain text\n");

    let job_path = tmp.path().join("custom-job.toml");
    write_file(
        &job_path,
        format!(
            "schema_version = 1\nid = \"ext_no_color\"\ntargets = [\"{}\"]\n",
            data_dir.display()
        )
        .as_bytes(),
    );

    let out = run_cli_with_env(
        &[
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            "--job",
            job_path.to_str().unwrap(),
        ],
        &[("NO_COLOR", "1")],
    );
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("\x1b["), "stdout contained ANSI: {stdout}");
    assert!(!stderr.contains("\x1b["), "stderr contained ANSI: {stderr}");
    assert!(!stderr.contains('\r'), "stderr contained CR: {stderr}");
}

#[cfg(unix)]
fn build_slow_corpus(dir: &Path, file_count: usize, filler_repeats: usize) {
    let filler = "normal non-sensitive corporate log line without identifiers 12345\n"
        .repeat(filler_repeats);
    for idx in 0..file_count {
        let content = format!("ИНН 500100732259\n{filler}");
        write_file(&dir.join(format!("doc_{idx:03}.txt")), content.as_bytes());
    }
}

#[cfg(unix)]
fn wait_for_running_scan_ulid(ws: &Path, timeout: Duration) -> Option<String> {
    let scans_dir = ws.join("scans");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(&scans_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let meta_path = path.join("meta.json");
                    if let Ok(raw) = fs::read_to_string(&meta_path)
                        && let Ok(val) = serde_json::from_str::<Value>(&raw)
                        && val["status"] == "Running"
                    {
                        return val["scan_ulid"].as_str().map(str::to_owned);
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

#[cfg(unix)]
fn send_signal(pid: u32, sig: &str) {
    let status = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .expect("failed to invoke kill");
    assert!(status.success(), "kill {sig} {pid} failed: {status}");
}

#[cfg(unix)]
#[test]
fn unix_sigint_pauses_scan_with_130_and_resume_completes_all_findings() {
    let tmp = TempDir::new().unwrap();
    let ws = setup_inn_workspace(tmp.path());

    let corpus = tmp.path().join("slow_corpus");
    let file_count = 64usize;
    build_slow_corpus(&corpus, file_count, 8000);

    let child = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "scan",
            corpus.to_str().unwrap(),
            "--threads",
            "1",
            "--memory-profile",
            "quiet",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scan");

    let ulid = wait_for_running_scan_ulid(&ws, Duration::from_secs(10))
        .expect("scan never entered Running state");
    send_signal(child.id(), "-INT");

    let output = child.wait_with_output().expect("wait child");
    assert_eq!(
        output.status.code(),
        Some(130),
        "expected exit code 130 after SIGINT, got {:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let meta_raw = fs::read_to_string(ws.join("scans").join(&ulid).join("meta.json")).unwrap();
    let meta_json: Value = serde_json::from_str(&meta_raw).unwrap();
    assert!(
        meta_json["status"]["Paused"].is_object() || meta_json["status"] == "Paused",
        "expected Paused status in meta.json, got: {meta_raw}"
    );

    let resumed = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--resume",
        &ulid,
    ]);
    assert_eq!(
        resumed.status.code(),
        Some(0),
        "resume failed: {}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let resumed_json: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(resumed_json["status"], "Completed");
    assert_eq!(resumed_json["affected_objects"], file_count as u64);
    assert_eq!(resumed_json["total_occurrences"], file_count as u64);
}

#[cfg(unix)]
#[test]
fn unix_sigterm_exits_with_130() {
    let tmp = TempDir::new().unwrap();
    let ws = setup_inn_workspace(tmp.path());

    let corpus = tmp.path().join("slow_corpus_term");
    build_slow_corpus(&corpus, 64, 8000);

    let child = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--quiet",
            "scan",
            corpus.to_str().unwrap(),
            "--threads",
            "1",
            "--memory-profile",
            "quiet",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scan");

    let _ulid = wait_for_running_scan_ulid(&ws, Duration::from_secs(10))
        .expect("scan never entered Running state");
    send_signal(child.id(), "-TERM");

    let output = child.wait_with_output().expect("wait child");
    assert_eq!(
        output.status.code(),
        Some(130),
        "expected exit code 130 after SIGTERM, got {:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn unix_double_sigint_forces_immediate_exit_130() {
    let tmp = TempDir::new().unwrap();
    let ws = setup_inn_workspace(tmp.path());

    let corpus = tmp.path().join("slow_corpus_double_int");
    build_slow_corpus(&corpus, 64, 8000);

    let child = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--quiet",
            "scan",
            corpus.to_str().unwrap(),
            "--threads",
            "1",
            "--memory-profile",
            "quiet",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scan");

    let _ulid = wait_for_running_scan_ulid(&ws, Duration::from_secs(10))
        .expect("scan never entered Running state");
    let pid = child.id();
    send_signal(pid, "-INT");
    std::thread::sleep(Duration::from_millis(20));
    // Best-effort 2nd SIGINT in case the process hasn't finished pausing yet
    let _ = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status();

    let output = child.wait_with_output().expect("wait child");
    assert_eq!(
        output.status.code(),
        Some(130),
        "expected exit code 130 after double SIGINT, got {:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}
