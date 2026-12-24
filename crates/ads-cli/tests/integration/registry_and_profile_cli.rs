#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use ads_app::{WorkspaceConfig, WorkspaceStore};
use ads_config::KeyProviderSetting;
use ads_plugin::tuf::builder::{
    RoleKeys, build_root_metadata, build_snapshot_metadata, build_targets_metadata,
    build_timestamp_metadata, sign_metadata, target_file_meta_from_bytes, write_static_repo,
};
use ads_plugin::tuf::{TargetBundleCustom, TufModuleDescriptor};
use ads_plugin::{PluginAbi, PluginKind};
use ads_plugin_runtime::current_native_target_triple;
use ed25519_dalek::{Signer, SigningKey};
use semver::{Version, VersionReq};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn make_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
}

fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.starts_with('/') {
        format!("file://{raw}")
    } else {
        format!("file:///{raw}")
    }
}

fn build_signed_bundle(
    signing_key: &SigningKey,
    index_json: &[u8],
    artifacts: &[(&str, &[u8])],
) -> Vec<u8> {
    let sig = signing_key.sign(index_json);
    let mut builder = tar::Builder::new(Vec::new());
    let mut append = |path: &str, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, Cursor::new(data))
            .expect("append tar entry");
    };
    append("index.json", index_json);
    append("index.sig", &sig.to_bytes());
    for (name, bytes) in artifacts {
        append(&format!("artifacts/{name}"), bytes);
    }
    builder.into_inner().expect("finish tar")
}

struct ModuleSpec<'a> {
    id: &'a str,
    version: &'a str,
    kind: PluginKind,
    abi: PluginAbi,
    target_triple: &'a str,
    requires_core: &'a str,
    filename: &'a str,
    payload: &'a [u8],
}

fn build_bundle_with_modules(
    bundle_key: &SigningKey,
    specs: &[ModuleSpec<'_>],
) -> (Vec<u8>, Vec<TufModuleDescriptor>) {
    let mut modules_json = Vec::new();
    let mut descriptors = Vec::new();
    let mut artifacts: Vec<(&str, &[u8])> = Vec::new();

    for spec in specs {
        modules_json.push(json!({
            "id": spec.id,
            "version": spec.version,
            "kind": spec.kind.as_str(),
            "abi": spec.abi.as_str(),
            "target_triple": spec.target_triple,
            "filename": spec.filename,
            "sha256_hex": sha256_hex(spec.payload),
            "size_bytes": spec.payload.len(),
            "requires_core": spec.requires_core,
            "companions": []
        }));
        descriptors.push(TufModuleDescriptor {
            id: spec.id.to_owned(),
            version: Version::parse(spec.version).expect("semver"),
            kind: spec.kind,
            abi: spec.abi,
            target_triple: spec.target_triple.to_owned(),
            requires_core: VersionReq::parse(spec.requires_core).expect("ver req"),
        });
        artifacts.push((spec.filename, spec.payload));
    }

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": modules_json
    });
    let index_bytes = serde_json::to_vec(&index).expect("index json");
    let bundle = build_signed_bundle(bundle_key, &index_bytes, &artifacts);
    (bundle, descriptors)
}

fn build_tuf_repo(
    repo_dir: &Path,
    root_key: &SigningKey,
    version: u64,
    expires_unix: u64,
    targets: &[(&str, &[u8], Vec<TufModuleDescriptor>)],
) -> Vec<u8> {
    let ts_key = make_signing_key(72);
    let snap_key = make_signing_key(73);
    let targets_key = make_signing_key(74);

    let root_meta = build_root_metadata(
        1,
        expires_unix,
        true,
        RoleKeys {
            keys: &[root_key],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&ts_key],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&snap_key],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&targets_key],
            threshold: 1,
        },
    )
    .expect("build root");
    let root_bytes = sign_metadata(root_meta, &[root_key]).expect("sign root");

    let mut targets_map = BTreeMap::new();
    let mut target_files: Vec<(&str, &[u8])> = Vec::new();
    for (filename, bytes, mods) in targets {
        targets_map.insert(
            (*filename).to_owned(),
            target_file_meta_from_bytes(
                bytes,
                Some(TargetBundleCustom {
                    modules: mods.clone(),
                }),
            ),
        );
        target_files.push((filename, bytes));
    }
    let targets_meta = build_targets_metadata(version, expires_unix, targets_map);
    let targets_bytes = sign_metadata(targets_meta, &[&targets_key]).expect("sign targets");

    let snap_meta = build_snapshot_metadata(version, expires_unix, version, &targets_bytes);
    let snap_bytes = sign_metadata(snap_meta, &[&snap_key]).expect("sign snapshot");

    let ts_meta = build_timestamp_metadata(version, expires_unix, version, &snap_bytes);
    let ts_bytes = sign_metadata(ts_meta, &[&ts_key]).expect("sign timestamp");

    write_static_repo(
        repo_dir,
        true,
        &[(1, &root_bytes)],
        &ts_bytes,
        version,
        &snap_bytes,
        version,
        &targets_bytes,
        &target_files,
    )
    .expect("write static repo");

    root_bytes
}

#[test]
fn cli_profile_user_rules_add_signature_regex_dictionary_and_remove_idempotent() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ws_str = ws.to_str().expect("utf8 ws");

    let create = crate::angryscan_cmd()
        .args(["--workspace", ws_str, "profile", "create", "custom"])
        .output()
        .expect("profile create");
    assert!(
        create.status.success(),
        "profile create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    // 1. add-signature
    let add_sig = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "--json",
            "profile",
            "add-signature",
            "custom",
            "--key",
            "user.sig.secret",
            "--literal",
            "TOP_SECRET_LITERAL",
            "--severity",
            "high",
            "--boundary",
            "whole-word",
            "--case-insensitive",
        ])
        .output()
        .expect("add-signature");
    assert!(
        add_sig.status.success(),
        "add-signature failed: {}",
        String::from_utf8_lossy(&add_sig.stderr)
    );
    let sig_json: Value = serde_json::from_slice(&add_sig.stdout).expect("sig json");
    assert_eq!(sig_json["key"], json!("user.sig.secret"));

    // 2. add-regex (valid Linear Pattern IR)
    let add_rx = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "--json",
            "profile",
            "add-regex",
            "custom",
            "--key",
            "user.rx.code",
            "--pattern",
            "CODE-[0-9]{4}",
            "--severity",
            "medium",
            "--boundary",
            "word-prefix",
        ])
        .output()
        .expect("add-regex");
    assert!(
        add_rx.status.success(),
        "add-regex failed: {}",
        String::from_utf8_lossy(&add_rx.stderr)
    );

    // 3. add-regex rejects invalid Linear Pattern IR (e.g. lookahead)
    let bad_rx = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "profile",
            "add-regex",
            "custom",
            "--key",
            "user.rx.bad",
            "--pattern",
            "(?=lookahead)abc",
            "--severity",
            "medium",
        ])
        .output()
        .expect("bad add-regex");
    assert!(
        !bad_rx.status.success(),
        "invalid Linear Pattern IR must fail"
    );

    // 4. add-dictionary --file (saved as-is without copying)
    let add_dict_file = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "--json",
            "profile",
            "add-dictionary",
            "custom",
            "--key",
            "user.dict.file",
            "--file",
            "dicts/terms.txt",
            "--severity",
            "high",
            "--boundary",
            "substring",
        ])
        .output()
        .expect("add-dictionary --file");
    assert!(
        add_dict_file.status.success(),
        "add-dictionary --file failed: {}",
        String::from_utf8_lossy(&add_dict_file.stderr)
    );
    assert!(
        !ws.join("dicts/terms.txt").exists(),
        "--file must be stored as-is without copying"
    );

    // 5. add-dictionary --entry
    let add_dict_inline = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "--json",
            "profile",
            "add-dictionary",
            "custom",
            "--key",
            "user.dict.inline",
            "--entry",
            "alpha",
            "--entry",
            "beta",
            "--severity",
            "low",
        ])
        .output()
        .expect("add-dictionary --entry");
    assert!(
        add_dict_inline.status.success(),
        "add-dictionary --entry failed: {}",
        String::from_utf8_lossy(&add_dict_inline.stderr)
    );

    // 6. Duplicate key rejected
    let dup_dict = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "profile",
            "add-dictionary",
            "custom",
            "--key",
            "user.dict.inline",
            "--entry",
            "gamma",
            "--severity",
            "low",
        ])
        .output()
        .expect("duplicate key");
    assert!(!dup_dict.status.success(), "duplicate key must fail");

    // 7. Relative ../ traversal rejected
    let trav_dict = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "profile",
            "add-dictionary",
            "custom",
            "--key",
            "user.dict.traversal",
            "--file",
            "../escape.txt",
            "--severity",
            "high",
        ])
        .output()
        .expect("traversal path");
    assert!(
        !trav_dict.status.success(),
        "relative ../ traversal path must fail"
    );

    // 8. --file and --entry are mutually exclusive
    let both_dict = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "profile",
            "add-dictionary",
            "custom",
            "--key",
            "user.dict.both",
            "--file",
            "dicts/a.txt",
            "--entry",
            "x",
            "--severity",
            "low",
        ])
        .output()
        .expect("both --file and --entry");
    assert!(
        !both_dict.status.success(),
        "--file and --entry must be mutually exclusive"
    );

    // Verify saved profile contains exact rules and uncopied path.
    let store = WorkspaceStore::portable(&ws);
    let loaded = store.load_profile("custom").expect("load custom profile");
    assert_eq!(loaded.user_signatures.len(), 1);
    assert_eq!(loaded.user_regexes.len(), 1);
    assert_eq!(loaded.user_dictionaries.len(), 2);
    assert_eq!(
        loaded.user_dictionaries[0].path.as_deref(),
        Some("dicts/terms.txt")
    );
    assert_eq!(
        loaded.user_dictionaries[1].entries.as_deref(),
        Some(&[String::from("alpha"), String::from("beta")][..])
    );

    // 9. remove-rule existing -> exit 0, removed: true
    let rm_ok = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "--json",
            "profile",
            "remove-rule",
            "custom",
            "--key",
            "user.sig.secret",
        ])
        .output()
        .expect("remove-rule existing");
    assert!(
        rm_ok.status.success(),
        "remove-rule failed: {}",
        String::from_utf8_lossy(&rm_ok.stderr)
    );
    let rm_ok_json: Value = serde_json::from_slice(&rm_ok.stdout).expect("rm_ok json");
    assert_eq!(rm_ok_json["removed"], json!(true));

    // 10. remove-rule missing -> idempotent exit 0, removed: false
    let rm_missing = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "--json",
            "profile",
            "remove-rule",
            "custom",
            "--key",
            "user.does.not.exist",
        ])
        .output()
        .expect("remove-rule missing");
    assert!(
        rm_missing.status.success(),
        "remove-rule on missing key must exit 0: {}",
        String::from_utf8_lossy(&rm_missing.stderr)
    );
    let rm_missing_json: Value = serde_json::from_slice(&rm_missing.stdout).expect("rm_missing");
    assert_eq!(rm_missing_json["removed"], json!(false));

    let after_rm = store.load_profile("custom").expect("reload profile");
    assert_eq!(after_rm.user_signatures.len(), 0);
    assert_eq!(after_rm.user_regexes.len(), 1);
    assert_eq!(after_rm.user_dictionaries.len(), 2);
}

#[test]
fn cli_scan_no_validators_skips_autoloaded_validator_plugin() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ws_str = ws.to_str().expect("utf8 ws");

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf();
    let include_dir = repo_root.join("spec").join("c");

    // Compile a native C11 validator that PASSes "VAL-1*" and FAILs everything else.
    let val_c = tmp.path().join("val_cli_test.c");
    fs::write(
        &val_c,
        r#"
#include "ads_plugin.h"
#include <string.h>

static ads_status_t val_validate(
    void* state,
    const char* key_utf8,
    size_t key_len,
    const ads_slice_t* items,
    size_t count,
    uint8_t* out_verdicts
) {
    (void)state; (void)key_utf8; (void)key_len;
    for (size_t i = 0; i < count; ++i) {
        if (items[i].len >= 5 && memcmp(items[i].ptr, "VAL-1", 5) == 0) {
            out_verdicts[i] = ADS_VERDICT_PASS;
        } else {
            out_verdicts[i] = ADS_VERDICT_FAIL;
        }
    }
    return ADS_OK;
}

static const ads_validator_ops_v1_t VAL_OPS = {
    .struct_size = ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
    .validate_batch = val_validate,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "val.cli";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = NULL;
    out_desc->shutdown = NULL;
    out_desc->ops = &VAL_OPS;
    return ADS_OK;
}
"#,
    )
    .expect("write val_cli_test.c");

    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else if cfg!(windows) {
        "dll"
    } else {
        "so"
    };
    let so_name = format!("libval_cli_test.{ext}");
    let so_path = tmp.path().join(&so_name);
    let cc_out = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-shared", "-fPIC", "-I"])
        .arg(&include_dir)
        .arg(&val_c)
        .arg("-o")
        .arg(&so_path)
        .output()
        .expect("invoke cc");
    assert!(
        cc_out.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&cc_out.stderr)
    );
    let so_bytes = fs::read(&so_path).expect("read compiled cdylib");

    // Package & install the validator plugin via CLI.
    let plugin_sk = make_signing_key(81);
    let plugin_pk_hex = hex::encode(plugin_sk.verifying_key().to_bytes());
    let manifest_bytes = br#"
id = "val.cli"
version = "1.0.0"
kind = "validator"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["validator:custom"]
isolation = "auto"
"#;
    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "val.cli",
            "version": "1.0.0",
            "kind": "validator",
            "abi": "native-c-abi",
            "target_triple": current_native_target_triple(),
            "filename": so_name,
            "sha256_hex": sha256_hex(&so_bytes),
            "size_bytes": so_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": [{
                "filename": "val.cli.manifest.toml",
                "sha256_hex": sha256_hex(manifest_bytes),
                "size_bytes": manifest_bytes.len(),
                "install_relpath": "manifest.toml"
            }]
        }]
    });
    let bundle_bytes = build_signed_bundle(
        &plugin_sk,
        &serde_json::to_vec(&index).expect("index json"),
        &[
            (&so_name, &so_bytes),
            ("val.cli.manifest.toml", manifest_bytes),
        ],
    );
    let bundle_path = tmp.path().join("val-cli.adsbundle");
    fs::write(&bundle_path, &bundle_bytes).expect("write bundle");

    let install = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "plugin",
            "install",
            bundle_path.to_str().unwrap(),
            "--pubkey",
            &plugin_pk_hex,
            "--trust",
            "--enable",
        ])
        .output()
        .expect("install validator plugin");
    assert!(
        install.status.success(),
        "plugin install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    // Compile minimal .adspack with detector invoking Custom("val.cli").
    let pack_sk = make_signing_key(82);
    let pack_pk_hex = hex::encode(pack_sk.verifying_key().to_bytes());
    let pack_path = compile_custom_validator_pack(tmp.path(), &pack_sk);

    let sample_file = tmp.path().join("sample.txt");
    fs::write(&sample_file, "VAL-100001 and VAL-200002\n").expect("write sample");

    // 1. Scan WITHOUT --no-validators: VAL-100001 passes, VAL-200002 is rejected -> 1 occurrence.
    let scan_with_val = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "--json",
            "scan",
            "--no-store",
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            sample_file.to_str().unwrap(),
        ])
        .output()
        .expect("scan with validator");
    assert!(
        scan_with_val.status.success(),
        "scan with validator failed: {}",
        String::from_utf8_lossy(&scan_with_val.stderr)
    );
    let with_val_json: Value =
        serde_json::from_slice(&scan_with_val.stdout).expect("with_val json");
    assert_eq!(with_val_json["total_occurrences"], json!(1));

    // 2. Scan WITH --no-validators: validator plugin skipped -> both VAL-100001 and VAL-200002 reported -> 2 occurrences.
    let scan_no_val = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "--json",
            "scan",
            "--no-store",
            "--no-validators",
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            sample_file.to_str().unwrap(),
        ])
        .output()
        .expect("scan --no-validators");
    assert!(
        scan_no_val.status.success(),
        "scan --no-validators failed: {}",
        String::from_utf8_lossy(&scan_no_val.stderr)
    );
    let no_val_json: Value = serde_json::from_slice(&scan_no_val.stdout).expect("no_val json");
    assert_eq!(no_val_json["total_occurrences"], json!(2));
}

fn compile_custom_validator_pack(tmp_dir: &Path, signing_key: &SigningKey) -> PathBuf {
    let pack_src = tmp_dir.join("val_pack_src");
    fs::create_dir_all(pack_src.join("detectors")).expect("mkdir detectors");
    fs::create_dir_all(pack_src.join("locales")).expect("mkdir locales");
    fs::write(
        pack_src.join("pack.toml"),
        "pack_id = \"test.valpack\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    )
    .expect("write pack.toml");
    fs::write(
        pack_src.join("detectors").join("val_token.yaml"),
        r#"key: "test.val_token"
version: "1.0.0"
severity: "high"
category: "secret"
jurisdiction: "global"
tags: ["val"]
pattern: 'VAL-[0-9]{6}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
validators:
  - CustomValidator:
      plugin_id: "val.cli"
scoring:
  prior: 0.0
  report_threshold: 0.5
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "PreserveFormat"
  keep_first: 4
  keep_last: 2
  mask_char: "*"
tests:
  tp:
    - text: "VAL-100001"
  fp:
    - text: "NOPE-000000"
"#,
    )
    .expect("write detector");
    let ftl = "detector-test-val-token-name = Val Token\ndetector-test-val-token-description = Val token\n";
    fs::write(pack_src.join("locales").join("en.ftl"), ftl).expect("write en.ftl");
    fs::write(pack_src.join("locales").join("ru.ftl"), ftl).expect("write ru.ftl");

    let key_file = tmp_dir.join("val_pack.key");
    fs::write(&key_file, hex::encode(signing_key.to_bytes())).expect("write signing key");
    let out_pack = tmp_dir.join("val_test.adspack");
    let out = crate::angryscan_cmd()
        .args([
            "pack",
            "build",
            "--dir",
            pack_src.to_str().unwrap(),
            "--out",
            out_pack.to_str().unwrap(),
            "--signing-key",
            key_file.to_str().unwrap(),
        ])
        .output()
        .expect("run pack build");
    assert!(
        out.status.success(),
        "pack build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out_pack
}

#[test]
fn cli_plugin_registry_full_keyless_cycle_and_separate_trust() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ws_str = ws.to_str().expect("utf8 ws");
    let repo_dir = tmp.path().join("tuf_repo");

    // Passphrase-protected workspace with NO ADS_PASSPHRASE and NO .adspack!
    let store = WorkspaceStore::portable(&ws);
    store.init_dirs().expect("init_dirs");
    store
        .save_config(&WorkspaceConfig {
            locale: String::from("en"),
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save config");

    let root_key = make_signing_key(91);
    let root_pk_hex = hex::encode(root_key.verifying_key().to_bytes());
    let bundle_key = make_signing_key(92);
    let bundle_pk_hex = hex::encode(bundle_key.verifying_key().to_bytes());
    let native_target = current_native_target_triple();

    // Multi-module wasm bundle v1.0.0 and v1.2.0 + incompatible v9.0.0
    let (bundle_v10, mods_v10) = build_bundle_with_modules(
        &bundle_key,
        &[
            ModuleSpec {
                id: "ads-cli-demo",
                version: "1.0.0",
                kind: PluginKind::Extractor,
                abi: PluginAbi::WasmWit,
                target_triple: "wasm32-wasip2",
                requires_core: ">=0.1.0",
                filename: "demo-1.0.wasm",
                payload: b"demo-1.0",
            },
            ModuleSpec {
                id: "ads-cli-helper",
                version: "1.0.0",
                kind: PluginKind::Extractor,
                abi: PluginAbi::WasmWit,
                target_triple: "wasm32-wasip2",
                requires_core: ">=0.1.0",
                filename: "helper-1.0.wasm",
                payload: b"helper-1.0",
            },
        ],
    );
    let (bundle_v12, mods_v12) = build_bundle_with_modules(
        &bundle_key,
        &[
            ModuleSpec {
                id: "ads-cli-demo",
                version: "1.2.0",
                kind: PluginKind::Extractor,
                abi: PluginAbi::WasmWit,
                target_triple: "wasm32-wasip2",
                requires_core: ">=0.1.0",
                filename: "demo-1.2.wasm",
                payload: b"demo-1.2",
            },
            ModuleSpec {
                id: "ads-cli-helper",
                version: "1.2.0",
                kind: PluginKind::Extractor,
                abi: PluginAbi::WasmWit,
                target_triple: "wasm32-wasip2",
                requires_core: ">=0.1.0",
                filename: "helper-1.2.wasm",
                payload: b"helper-1.2",
            },
        ],
    );
    let (bundle_incompat, mods_incompat) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-cli-demo",
            version: "9.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::WasmWit,
            target_triple: "wasm32-wasip2",
            requires_core: ">=99.0.0",
            filename: "demo-9.0.wasm",
            payload: b"demo-9.0",
        }],
    );

    // Dual-target plugin (native + wasm32-wasip2)
    let (dual_native, mods_dual_native) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-cli-dual",
            version: "2.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::NativeCAbi,
            target_triple: native_target,
            requires_core: ">=0.1.0",
            filename: "libcli_dual.so",
            payload: b"native-dual",
        }],
    );
    let (dual_wasm, mods_dual_wasm) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-cli-dual",
            version: "2.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::WasmWit,
            target_triple: "wasm32-wasip2",
            requires_core: ">=0.1.0",
            filename: "cli_dual.wasm",
            payload: b"wasm-dual",
        }],
    );

    let root_bytes = build_tuf_repo(
        &repo_dir,
        &root_key,
        1,
        now_unix() + 86_400,
        &[
            ("cli-demo-1.0.0.adsbundle", &bundle_v10, mods_v10),
            ("cli-demo-1.2.0.adsbundle", &bundle_v12, mods_v12),
            ("cli-demo-9.0.0.adsbundle", &bundle_incompat, mods_incompat),
            (
                "cli-dual-native-2.0.0.adsbundle",
                &dual_native,
                mods_dual_native,
            ),
            ("cli-dual-wasm-2.0.0.adsbundle", &dual_wasm, mods_dual_wasm),
        ],
    );
    let root_file = tmp.path().join("root.json");
    fs::write(&root_file, &root_bytes).expect("write root.json");
    let repo_url = path_to_file_url(&repo_dir);

    // 1. plugin registry init (without --trust)
    let init_out = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "--json",
            "plugin",
            "registry",
            "init",
            "--root",
            root_file.to_str().unwrap(),
            "--url",
            &repo_url,
            "--pubkey",
            &root_pk_hex,
        ])
        .output()
        .expect("registry init");
    assert!(
        init_out.status.success(),
        "registry init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init_out.stdout).expect("init json");
    assert_eq!(init_json["root_version"], json!(1));
    assert_eq!(init_json["trusted_bundle_key_added"], json!(false));

    // 2. plugin update
    let update_out = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args(["--workspace", ws_str, "--json", "plugin", "update"])
        .output()
        .expect("plugin update");
    assert!(
        update_out.status.success(),
        "plugin update failed: {}",
        String::from_utf8_lossy(&update_out.stderr)
    );
    let update_json: Value = serde_json::from_slice(&update_out.stdout).expect("update json");
    assert_eq!(update_json["target_count"], json!(5));
    assert_eq!(update_json["module_count"], json!(7));

    // 3. plugin registry list
    let list_out = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "--json",
            "plugin",
            "registry",
            "list",
        ])
        .output()
        .expect("registry list");
    assert!(
        list_out.status.success(),
        "registry list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("list json");
    assert_eq!(list_json.as_array().expect("array").len(), 7);

    // 4. plugin search (case-insensitive substring)
    let search_out = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "--json",
            "plugin",
            "search",
            "CLI-DEMO",
        ])
        .output()
        .expect("plugin search");
    assert!(
        search_out.status.success(),
        "plugin search failed: {}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let search_json: Value = serde_json::from_slice(&search_out.stdout).expect("search json");
    assert_eq!(search_json.as_array().expect("array").len(), 3);

    // 5. plugin fetch rejected due to separate trust (bundle key not in plugins/trust.toml)
    let fetch_untrusted = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args(["--workspace", ws_str, "plugin", "fetch", "ads-cli-demo"])
        .output()
        .expect("fetch untrusted");
    assert!(
        !fetch_untrusted.status.success(),
        "fetch must fail when bundle key is not trusted"
    );
    let untrusted_stderr = String::from_utf8_lossy(&fetch_untrusted.stderr);
    assert!(
        untrusted_stderr.to_ascii_lowercase().contains("signature"),
        "expected signature error, got: {untrusted_stderr}"
    );

    // 6. plugin trust add <bundle_pk>
    let trust_add = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "plugin",
            "trust",
            "add",
            &bundle_pk_hex,
        ])
        .output()
        .expect("trust add");
    assert!(
        trust_add.status.success(),
        "trust add failed: {}",
        String::from_utf8_lossy(&trust_add.stderr)
    );

    // 7. plugin fetch ads-cli-demo --enable -> installs v1.2.0 (max compatible, wasm32-wasip2 fallback),
    // installs both modules, enables ONLY ads-cli-demo!
    let fetch_ok = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "--json",
            "plugin",
            "fetch",
            "ads-cli-demo",
            "--enable",
        ])
        .output()
        .expect("fetch ads-cli-demo");
    assert!(
        fetch_ok.status.success(),
        "fetch ads-cli-demo failed: {}",
        String::from_utf8_lossy(&fetch_ok.stderr)
    );
    let fetch_json: Value = serde_json::from_slice(&fetch_ok.stdout).expect("fetch json");
    assert_eq!(fetch_json["plugin_id"], json!("ads-cli-demo"));
    assert_eq!(fetch_json["version"], json!("1.2.0"));
    assert_eq!(fetch_json["target_triple"], json!("wasm32-wasip2"));
    assert_eq!(fetch_json["enabled"], json!(true));
    assert_eq!(
        fetch_json["installed_modules"]
            .as_array()
            .expect("installed_modules")
            .len(),
        2
    );

    let state = store.load_plugin_state().expect("load state");
    assert_eq!(state.enabled, vec![String::from("ads-cli-demo")]);

    // 8. plugin registry init --root ... --pubkey ... --trust (NO --url) preserves default_url!
    let reinit = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "--json",
            "plugin",
            "registry",
            "init",
            "--root",
            root_file.to_str().unwrap(),
            "--pubkey",
            &root_pk_hex,
            "--trust",
        ])
        .output()
        .expect("reinit without --url");
    assert!(
        reinit.status.success(),
        "reinit failed: {}",
        String::from_utf8_lossy(&reinit.stderr)
    );
    let reinit_json: Value = serde_json::from_slice(&reinit.stdout).expect("reinit json");
    assert_eq!(reinit_json["trusted_bundle_key_added"], json!(true));
    assert_eq!(
        store
            .load_plugin_registry_config()
            .expect("registry cfg")
            .default_url
            .as_deref(),
        Some(repo_url.as_str()),
        "reinit without --url must NOT overwrite default_url"
    );

    // 9. Re-run update + fetch ads-cli-dual -> prefers native target triple!
    let update2 = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args(["--workspace", ws_str, "plugin", "update"])
        .output()
        .expect("update2");
    assert!(update2.status.success());

    let fetch_dual = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "--json",
            "plugin",
            "fetch",
            "ads-cli-dual",
            "--enable",
        ])
        .output()
        .expect("fetch dual");
    assert!(
        fetch_dual.status.success(),
        "fetch dual failed: {}",
        String::from_utf8_lossy(&fetch_dual.stderr)
    );
    let dual_json: Value = serde_json::from_slice(&fetch_dual.stdout).expect("dual json");
    assert_eq!(dual_json["target_triple"], json!(native_target));

    // 10. --trust-root emits warning to stderr AND in JSON warnings.
    let trust_root_out = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "--json",
            "plugin",
            "registry",
            "init",
            "--root",
            root_file.to_str().unwrap(),
            "--trust-root",
        ])
        .output()
        .expect("init --trust-root");
    assert!(
        trust_root_out.status.success(),
        "init --trust-root failed: {}",
        String::from_utf8_lossy(&trust_root_out.stderr)
    );
    let trust_root_stderr = String::from_utf8_lossy(&trust_root_out.stderr);
    assert!(
        trust_root_stderr.to_ascii_lowercase().contains("warning"),
        "expected warning on stderr for --trust-root, got: {trust_root_stderr}"
    );
    let trust_root_json: Value =
        serde_json::from_slice(&trust_root_out.stdout).expect("trust_root json");
    assert_ne!(
        trust_root_json["warnings"]
            .as_array()
            .expect("warnings")
            .len(),
        0
    );

    // 11. --trust-root conflicts with --pubkey at CLI argument parsing level.
    let conflict_out = crate::angryscan_cmd()
        .env_remove("ADS_PASSPHRASE")
        .args([
            "--workspace",
            ws_str,
            "plugin",
            "registry",
            "init",
            "--root",
            root_file.to_str().unwrap(),
            "--pubkey",
            &root_pk_hex,
            "--trust-root",
        ])
        .output()
        .expect("init --trust-root --pubkey");
    assert!(
        !conflict_out.status.success(),
        "--trust-root with --pubkey must be rejected by CLI"
    );
}

#[cfg(not(feature = "online-registry"))]
#[test]
fn cli_plugin_update_rejects_https_without_online_registry_feature() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ws_str = ws.to_str().expect("utf8 ws");
    let repo_dir = tmp.path().join("repo");

    let root_key = make_signing_key(95);
    let root_pk_hex = hex::encode(root_key.verifying_key().to_bytes());
    let bundle_key = make_signing_key(96);
    let (bundle, mods) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-offline-cli",
            version: "1.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::WasmWit,
            target_triple: "wasm32-wasip2",
            requires_core: ">=0.1.0",
            filename: "offline.wasm",
            payload: b"offline",
        }],
    );
    let root_bytes = build_tuf_repo(
        &repo_dir,
        &root_key,
        1,
        now_unix() + 86_400,
        &[("offline-1.0.0.adsbundle", &bundle, mods)],
    );
    let root_file = tmp.path().join("root.json");
    fs::write(&root_file, &root_bytes).expect("write root.json");

    let init = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "plugin",
            "registry",
            "init",
            "--root",
            root_file.to_str().unwrap(),
            "--pubkey",
            &root_pk_hex,
        ])
        .output()
        .expect("init");
    assert!(init.status.success());

    let upd = crate::angryscan_cmd()
        .args([
            "--workspace",
            ws_str,
            "plugin",
            "update",
            "--url",
            "https://registry.example.invalid/repo",
        ])
        .output()
        .expect("update https");
    assert!(
        !upd.status.success(),
        "https update must fail when compiled without online-registry"
    );
    let stderr = String::from_utf8_lossy(&upd.stderr);
    assert!(
        stderr.contains("online-registry") || stderr.contains("unsupported registry transport"),
        "expected unsupported transport error, got: {stderr}"
    );
}
