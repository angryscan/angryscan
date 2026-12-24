#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ads_app::{AppError, PluginService, WorkspaceConfig, WorkspaceStore};
use ads_config::KeyProviderSetting;
use ads_plugin::tuf::builder::{
    RoleKeys, build_root_metadata, build_snapshot_metadata, build_targets_metadata,
    build_timestamp_metadata, sign_metadata, target_file_meta_from_bytes, write_static_repo,
};
use ads_plugin::tuf::{TargetBundleCustom, TufError, TufModuleDescriptor};
use ads_plugin::{BundleError, PluginAbi, PluginKind};
use ads_plugin_runtime::current_native_target_triple;
use ed25519_dalek::{Signer, SigningKey};
use semver::{Version, VersionReq};
use serde_json::json;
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
    let ts_key = make_signing_key(22);
    let snap_key = make_signing_key(23);
    let targets_key = make_signing_key(24);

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
fn registry_init_separate_trust_url_preservation_and_unverified_warning() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let repo_dir = tmp.path().join("repo");

    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    store
        .save_config(&WorkspaceConfig {
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save config");

    let root_key = make_signing_key(41);
    let root_pk_hex = hex::encode(root_key.verifying_key().to_bytes());
    let bundle_key = make_signing_key(42);
    let (bundle, mods) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-demo-a",
            version: "1.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::WasmWit,
            target_triple: "wasm32-wasip2",
            requires_core: ">=0.1.0",
            filename: "demo-a.wasm",
            payload: b"wasm-a",
        }],
    );
    let expires = now_unix() + 86_400;
    let root_bytes = build_tuf_repo(
        &repo_dir,
        &root_key,
        1,
        expires,
        &[("demo-a-1.0.0.adsbundle", &bundle, mods)],
    );
    let root_file = tmp.path().join("root.json");
    fs::write(&root_file, &root_bytes).expect("write root.json");

    let svc = PluginService::new(&store);

    // trust_bundle_key=true without pubkey must fail validation.
    assert!(
        svc.registry_init(&root_file, None, None, true, false)
            .is_err(),
        "trust_bundle_key=true without pubkey must fail"
    );

    // trust_root_unverified=true combined with pubkey must be rejected (with or without trust_bundle_key)
    // and must not persist anything to plugins/trust.toml.
    for trust_bundle_key in [false, true] {
        let conflict_err = svc
            .registry_init(&root_file, None, Some(&root_pk_hex), trust_bundle_key, true)
            .expect_err("trust_root_unverified + pubkey must be rejected");
        assert!(
            matches!(conflict_err, AppError::InvalidInput(_)),
            "expected InvalidInput for trust_root_unverified + pubkey, got: {conflict_err:?}"
        );
    }
    assert!(
        store
            .load_plugin_trust()
            .expect("load trust")
            .trusted_pubkeys
            .is_empty(),
        "rejected trust_root_unverified + pubkey must not modify plugins/trust.toml"
    );

    // Unverified without pubkey and without trust_root_unverified fails with UnauthorizedBootstrapRoot.
    let unauth = svc
        .registry_init(&root_file, None, None, false, false)
        .expect_err("untrusted bootstrap root must fail");
    assert!(matches!(
        unauth,
        AppError::Tuf(TufError::UnauthorizedBootstrapRoot(_))
    ));

    // trust_root_unverified=true succeeds and returns a warning.
    let warn_report = svc
        .registry_init(&root_file, None, None, false, true)
        .expect("trust_root_unverified init");
    assert_eq!(warn_report.root_version, 1);
    assert!(warn_report.consistent_snapshot);
    assert!(!warn_report.trusted_bundle_key_added);
    assert_eq!(warn_report.warnings.len(), 1);

    // Init with url + pubkey (trust_bundle_key=false): sets default_url, does NOT add pubkey to trust.toml.
    let repo_url = path_to_file_url(&repo_dir);
    let init_report = svc
        .registry_init(
            &root_file,
            Some(&repo_url),
            Some(&root_pk_hex),
            false,
            false,
        )
        .expect("registry_init with url + pubkey");
    assert_eq!(init_report.url.as_deref(), Some(repo_url.as_str()));
    assert!(!init_report.trusted_bundle_key_added);
    assert_eq!(init_report.warnings.len(), 0);
    assert!(
        store
            .load_plugin_trust()
            .expect("load trust")
            .trusted_pubkeys
            .is_empty(),
        "root pubkey must NOT be added to trust.toml when trust_bundle_key=false"
    );

    // Re-init with url=None and trust_bundle_key=true MUST preserve existing default_url!
    let reinit_report = svc
        .registry_init(&root_file, None, Some(&root_pk_hex), true, false)
        .expect("registry_init with url=None + trust_bundle_key=true");
    assert!(reinit_report.trusted_bundle_key_added);
    assert_eq!(
        store
            .load_plugin_registry_config()
            .expect("load registry config")
            .default_url
            .as_deref(),
        Some(repo_url.as_str()),
        "url=None must NOT overwrite existing default_url"
    );
    assert!(
        store
            .load_plugin_trust()
            .expect("load trust")
            .trusted_pubkeys
            .contains(&root_pk_hex)
    );
}

#[test]
fn registry_update_list_and_install_semver_target_fallback_and_selective_enable() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let repo_dir = tmp.path().join("repo");

    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    store
        .save_config(&WorkspaceConfig {
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save config");

    let root_key = make_signing_key(51);
    let root_pk_hex = hex::encode(root_key.verifying_key().to_bytes());
    let bundle_key = make_signing_key(52);
    let bundle_pk_hex = hex::encode(bundle_key.verifying_key().to_bytes());
    let native_target = current_native_target_triple();

    // Multi-module bundle for wasm-only plugin (v1.2.0 and v1.10.0, plus incompatible v9.0.0)
    let (wasm_v12, mods_wasm_v12) = build_bundle_with_modules(
        &bundle_key,
        &[
            ModuleSpec {
                id: "ads-wasm-only",
                version: "1.2.0",
                kind: PluginKind::Extractor,
                abi: PluginAbi::WasmWit,
                target_triple: "wasm32-wasip2",
                requires_core: ">=0.1.0",
                filename: "wasm-only-1.2.wasm",
                payload: b"wasm-1.2",
            },
            ModuleSpec {
                id: "ads-sidekick",
                version: "1.2.0",
                kind: PluginKind::Extractor,
                abi: PluginAbi::WasmWit,
                target_triple: "wasm32-wasip2",
                requires_core: ">=0.1.0",
                filename: "sidekick-1.2.wasm",
                payload: b"sidekick-1.2",
            },
        ],
    );
    let (wasm_v110, mods_wasm_v110) = build_bundle_with_modules(
        &bundle_key,
        &[
            ModuleSpec {
                id: "ads-wasm-only",
                version: "1.10.0",
                kind: PluginKind::Extractor,
                abi: PluginAbi::WasmWit,
                target_triple: "wasm32-wasip2",
                requires_core: ">=0.1.0",
                filename: "wasm-only-1.10.wasm",
                payload: b"wasm-1.10",
            },
            ModuleSpec {
                id: "ads-sidekick",
                version: "1.10.0",
                kind: PluginKind::Extractor,
                abi: PluginAbi::WasmWit,
                target_triple: "wasm32-wasip2",
                requires_core: ">=0.1.0",
                filename: "sidekick-1.10.wasm",
                payload: b"sidekick-1.10",
            },
        ],
    );
    let (wasm_incompat, mods_wasm_incompat) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-wasm-only",
            version: "9.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::WasmWit,
            target_triple: "wasm32-wasip2",
            requires_core: ">=99.0.0",
            filename: "wasm-only-9.0.wasm",
            payload: b"wasm-9.0",
        }],
    );

    // Dual-target plugin: both native and wasm32-wasip2 exist -> native must be preferred!
    let (dual_native, mods_dual_native) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-dual",
            version: "2.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::NativeCAbi,
            target_triple: native_target,
            requires_core: ">=0.1.0",
            filename: "libdual.so",
            payload: b"native-dual",
        }],
    );
    let (dual_wasm, mods_dual_wasm) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-dual",
            version: "2.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::WasmWit,
            target_triple: "wasm32-wasip2",
            requires_core: ">=0.1.0",
            filename: "dual.wasm",
            payload: b"wasm-dual",
        }],
    );

    let expires = now_unix() + 86_400;
    let root_bytes = build_tuf_repo(
        &repo_dir,
        &root_key,
        1,
        expires,
        &[
            ("wasm-only-1.2.0.adsbundle", &wasm_v12, mods_wasm_v12),
            ("wasm-only-1.10.0.adsbundle", &wasm_v110, mods_wasm_v110),
            (
                "wasm-only-9.0.0.adsbundle",
                &wasm_incompat,
                mods_wasm_incompat,
            ),
            (
                "dual-native-2.0.0.adsbundle",
                &dual_native,
                mods_dual_native,
            ),
            ("dual-wasm-2.0.0.adsbundle", &dual_wasm, mods_dual_wasm),
        ],
    );
    let root_file = tmp.path().join("root.json");
    fs::write(&root_file, &root_bytes).expect("write root.json");

    let svc = PluginService::new(&store);
    let repo_url = path_to_file_url(&repo_dir);

    // Update before init fails clearly.
    assert!(svc.registry_update(None, false).is_err());

    svc.registry_init(
        &root_file,
        Some(&repo_url),
        Some(&root_pk_hex),
        false,
        false,
    )
    .expect("registry_init");

    let update_report = svc.registry_update(None, false).expect("registry_update");
    assert_eq!(update_report.source_url, repo_url);
    assert_eq!(update_report.root_version, 1);
    assert_eq!(update_report.targets_version, 1);
    assert_eq!(update_report.target_count, 5);
    assert_eq!(update_report.module_count, 7);
    // Update must NOT auto-install or enable any plugins.
    assert_eq!(svc.list().expect("list installed").len(), 0);

    // registry_list sorting: id asc, version SemVer desc (9.0.0 > 1.10.0 > 1.2.0), target_triple asc.
    let catalog = svc.registry_list(None).expect("registry_list");
    let wasm_only_versions: Vec<(&str, bool)> = catalog
        .iter()
        .filter(|m| m.id == "ads-wasm-only")
        .map(|m| (m.version.as_str(), m.compatible_with_core))
        .collect();
    assert_eq!(
        wasm_only_versions,
        vec![("9.0.0", false), ("1.10.0", true), ("1.2.0", true)]
    );

    // target_filter works.
    let native_only = svc
        .registry_list(Some(native_target))
        .expect("registry_list native");
    assert_eq!(native_only.len(), 1);
    assert_eq!(native_only[0].id, "ads-dual");

    // Separate trust: bundle_key is NOT in trust.toml yet -> fetch must fail with InvalidRegistrySignature.
    let untrusted_err = svc
        .registry_install("ads-wasm-only", None, None, None, false, false)
        .expect_err("untrusted bundle key must fail");
    assert!(
        matches!(
            untrusted_err,
            AppError::Tuf(TufError::Bundle(BundleError::InvalidRegistrySignature))
        ),
        "expected InvalidRegistrySignature, got: {untrusted_err:?}"
    );

    // Trust bundle key, then install ads-wasm-only with enable=true:
    // - picks max compatible SemVer (1.10.0, skipping incompatible 9.0.0)
    // - falls back to wasm32-wasip2
    // - installs both ads-wasm-only and ads-sidekick, but enables ONLY ads-wasm-only!
    svc.trust_add(&bundle_pk_hex).expect("trust bundle key");
    let install_wasm = svc
        .registry_install("ads-wasm-only", None, None, None, false, true)
        .expect("install ads-wasm-only");
    assert_eq!(install_wasm.plugin_id, "ads-wasm-only");
    assert_eq!(install_wasm.version, "1.10.0");
    assert_eq!(install_wasm.target_triple, "wasm32-wasip2");
    assert!(install_wasm.enabled);
    assert_eq!(install_wasm.installed_modules.len(), 2);

    let state = store.load_plugin_state().expect("load state");
    assert_eq!(state.enabled, vec![String::from("ads-wasm-only")]);

    // Install ads-dual without target_override -> prefers current_native_target_triple().
    let install_dual = svc
        .registry_install("ads-dual", None, None, None, false, false)
        .expect("install ads-dual");
    assert_eq!(install_dual.target_triple, native_target);
    assert_eq!(install_dual.target_filename, "dual-native-2.0.0.adsbundle");
}

#[cfg(unix)]
#[test]
fn registry_update_surfaces_local_symlink_store_error_without_mirror_fallback() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let repo1_dir = tmp.path().join("repo1");
    let repo2_dir = tmp.path().join("repo2");

    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");

    let root_key = make_signing_key(71);
    let root_pk_hex = hex::encode(root_key.verifying_key().to_bytes());
    let bundle_key = make_signing_key(72);
    let (bundle, mods) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-symlink-check",
            version: "1.0.0",
            kind: PluginKind::Extractor,
            abi: PluginAbi::WasmWit,
            target_triple: "wasm32-wasip2",
            requires_core: ">=0.1.0",
            filename: "symlink-check.wasm",
            payload: b"wasm-payload",
        }],
    );
    let expires = now_unix() + 86_400;
    let root_bytes = build_tuf_repo(
        &repo1_dir,
        &root_key,
        1,
        expires,
        &[("symlink-check-1.0.0.adsbundle", &bundle, mods.clone())],
    );
    let _ = build_tuf_repo(
        &repo2_dir,
        &root_key,
        1,
        expires,
        &[("symlink-check-1.0.0.adsbundle", &bundle, mods)],
    );
    let root_file = tmp.path().join("root.json");
    fs::write(&root_file, &root_bytes).expect("write root.json");

    let svc = PluginService::new(&store);
    let url1 = path_to_file_url(&repo1_dir);
    let url2 = path_to_file_url(&repo2_dir);
    svc.registry_init(&root_file, Some(&url1), Some(&root_pk_hex), false, false)
        .expect("registry_init");

    let mut reg_cfg = store
        .load_plugin_registry_config()
        .expect("load registry cfg");
    reg_cfg.mirrors = vec![url2];
    store
        .save_plugin_registry_config(&reg_cfg)
        .expect("save registry cfg with mirror");

    // Replace active TUF generation with a symlinked directory to simulate local cache tampering.
    let external_dir = tmp.path().join("external-gen");
    fs::create_dir_all(&external_dir).expect("create external dir");
    fs::write(external_dir.join("root.json"), &root_bytes).expect("write external root.json");
    let tuf_dir = store.paths().plugins_registry_tuf_dir();
    let sym_gen = tuf_dir.join("gen-symlink");
    std::os::unix::fs::symlink(&external_dir, &sym_gen).expect("create symlink gen");
    fs::write(
        tuf_dir.join("current.json"),
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "generation": "gen-symlink",
            "generation_num": 99,
            "has_full_metadata": false,
        }))
        .expect("serialize current.json"),
    )
    .expect("overwrite current.json");

    let err = svc
        .registry_update(None, false)
        .expect_err("local symlink tampering must fail");
    assert!(
        matches!(err, AppError::Tuf(TufError::InvalidMetadata { .. })),
        "expected InvalidMetadata (no mirror fallback), got: {err:?}"
    );
    assert!(
        !err.to_string()
            .contains("all 2 plugin registry mirrors failed"),
        "local store error must not be masked as mirror failure: {err}"
    );
}

#[cfg(not(feature = "online-registry"))]
#[test]
fn registry_update_rejects_https_when_online_registry_feature_is_disabled() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let repo_dir = tmp.path().join("repo");

    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    let root_key = make_signing_key(61);
    let root_pk_hex = hex::encode(root_key.verifying_key().to_bytes());
    let bundle_key = make_signing_key(62);
    let (bundle, mods) = build_bundle_with_modules(
        &bundle_key,
        &[ModuleSpec {
            id: "ads-offline-test",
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

    let svc = PluginService::new(&store);
    svc.registry_init(
        &root_file,
        Some("https://registry.example.invalid/repo"),
        Some(&root_pk_hex),
        false,
        false,
    )
    .expect("init with https url");

    let err = svc
        .registry_update(None, false)
        .expect_err("https update must fail without online-registry");
    assert!(
        matches!(err, AppError::UnsupportedTransport(_)),
        "expected UnsupportedTransport, got: {err:?}"
    );
    // Verify config stored default_url cleanly.
    let cfg: ads_app::PluginRegistryConfig = store.load_plugin_registry_config().expect("load cfg");
    assert_eq!(
        cfg.default_url.as_deref(),
        Some("https://registry.example.invalid/repo")
    );
}
