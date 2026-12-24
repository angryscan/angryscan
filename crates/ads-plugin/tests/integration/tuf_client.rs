use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

use ads_plugin::tuf::builder::{
    RoleKeys, build_root_metadata, build_snapshot_metadata, build_targets_metadata,
    build_timestamp_metadata, key_spec_from_signing_key, sign_metadata,
    target_file_meta_from_bytes, write_static_repo,
};
use ads_plugin::tuf::{
    FileTufTransport, MAX_ROOT_BYTES, MAX_ROOT_ROTATIONS, MAX_SNAPSHOT_BYTES, MAX_TARGETS_BYTES,
    MAX_TIMESTAMP_BYTES, SnapshotMetaFile, TargetBundleCustom, TufClient, TufError, TufHashes,
    TufModuleDescriptor, TufSignature, TufTransport, canonical_json_bytes, compute_keyid,
    format_rfc3339_utc, parse_rfc3339_utc, validate_target_name, verify_bootstrap_root,
};
use ads_plugin::{BundleStreamLimits, PluginAbi, PluginKind, RegistryTrustStore};
use ed25519_dalek::{Signer, SigningKey};
use semver::{Version, VersionReq};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const NOW_UNIX: u64 = 1_798_000_000; // ~2026-12-23
const FUTURE_UNIX: u64 = NOW_UNIX + 86_400 * 30;
const PAST_UNIX: u64 = NOW_UNIX - 3600;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn build_signed_adsbundle(
    bundle_signer: &SigningKey,
    id: &str,
    version: &str,
    target_triple: &str,
    filename: &str,
    artifact_bytes: &[u8],
) -> Vec<u8> {
    let sha = hex::encode(Sha256::digest(artifact_bytes));
    let index_json = format!(
        r#"{{
  "schema_version": 1,
  "generated_at": "2026-12-09T12:00:00Z",
  "modules": [
    {{
      "id": "{id}",
      "version": "{version}",
      "kind": "validator",
      "abi": "native-c-abi",
      "target_triple": "{target_triple}",
      "filename": "{filename}",
      "sha256_hex": "{sha}",
      "size_bytes": {},
      "requires_core": ">=1.0.0"
    }}
  ]
}}"#,
        artifact_bytes.len()
    )
    .into_bytes();
    let sig = bundle_signer.sign(&index_json).to_bytes();

    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        for (path, data) in [
            ("index.json", index_json.as_slice()),
            ("index.sig", sig.as_slice()),
            (&format!("artifacts/{filename}"), artifact_bytes),
        ] {
            let mut header = tar::Header::new_ustar();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder
                .append_data(&mut header, path, data)
                .expect("append tar entry");
        }
        builder.finish().expect("finish tar");
    }
    out
}

struct MapTransport {
    files: BTreeMap<String, Vec<u8>>,
    calls: AtomicUsize,
}

impl MapTransport {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            calls: AtomicUsize::new(0),
        }
    }

    fn insert(&mut self, path: impl Into<String>, bytes: Vec<u8>) {
        self.files.insert(path.into(), bytes);
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TufTransport for MapTransport {
    fn fetch_metadata(&self, relative_path: &str, max_bytes: usize) -> Result<Vec<u8>, TufError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let Some(data) = self.files.get(relative_path) else {
            return Err(TufError::NotFound(relative_path.to_owned()));
        };
        if data.len() > max_bytes {
            return Err(TufError::SizeLimitExceeded {
                path: relative_path.to_owned(),
                max_bytes: max_bytes as u64,
            });
        }
        Ok(data.clone())
    }

    fn fetch_target_to_writer(
        &self,
        relative_path: &str,
        max_bytes: u64,
        writer: &mut dyn Write,
    ) -> Result<u64, TufError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let Some(data) = self.files.get(relative_path) else {
            return Err(TufError::NotFound(relative_path.to_owned()));
        };
        if data.len() as u64 > max_bytes {
            return Err(TufError::SizeLimitExceeded {
                path: relative_path.to_owned(),
                max_bytes,
            });
        }
        writer.write_all(data)?;
        Ok(data.len() as u64)
    }
}

struct TestRepoFixture {
    root_sk: SigningKey,
    ts_sk: SigningKey,
    snap_sk: SigningKey,
    targets_sk: SigningKey,
    bundle_sk: SigningKey,
    root_bytes: Vec<u8>,
    ts_bytes: Vec<u8>,
    snap_bytes: Vec<u8>,
    targets_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    target_name: String,
    consistent_snapshot: bool,
}

impl TestRepoFixture {
    fn build(consistent_snapshot: bool) -> Self {
        let root_sk = key(1);
        let ts_sk = key(2);
        let snap_sk = key(3);
        let targets_sk = key(4);
        let bundle_sk = key(5);

        let bundle_bytes = build_signed_adsbundle(
            &bundle_sk,
            "my-validator",
            "1.0.0",
            "x86_64-unknown-linux-gnu",
            "libmy_validator.so",
            b"\x7fELF-validator-bytes",
        );
        let target_name = String::from("my-validator-1.0.0.adsbundle");

        let custom = TargetBundleCustom {
            modules: vec![TufModuleDescriptor {
                id: String::from("my-validator"),
                version: Version::new(1, 0, 0),
                kind: PluginKind::Validator,
                abi: PluginAbi::NativeCAbi,
                target_triple: String::from("x86_64-unknown-linux-gnu"),
                requires_core: VersionReq::parse(">=1.0.0").expect("req"),
            }],
        };

        let mut targets_map = BTreeMap::new();
        targets_map.insert(
            target_name.clone(),
            target_file_meta_from_bytes(&bundle_bytes, Some(custom)),
        );
        let targets = build_targets_metadata(1, FUTURE_UNIX, targets_map);
        let targets_bytes = sign_metadata(targets, &[&targets_sk]).expect("sign targets");

        let snap = build_snapshot_metadata(1, FUTURE_UNIX, 1, &targets_bytes);
        let snap_bytes = sign_metadata(snap, &[&snap_sk]).expect("sign snapshot");

        let ts = build_timestamp_metadata(1, FUTURE_UNIX, 1, &snap_bytes);
        let ts_bytes = sign_metadata(ts, &[&ts_sk]).expect("sign timestamp");

        let root = build_root_metadata(
            1,
            FUTURE_UNIX,
            consistent_snapshot,
            RoleKeys {
                keys: &[&root_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&ts_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&snap_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&targets_sk],
                threshold: 1,
            },
        )
        .expect("build root");
        let root_bytes = sign_metadata(root, &[&root_sk]).expect("sign root");

        Self {
            root_sk,
            ts_sk,
            snap_sk,
            targets_sk,
            bundle_sk,
            root_bytes,
            ts_bytes,
            snap_bytes,
            targets_bytes,
            bundle_bytes,
            target_name,
            consistent_snapshot,
        }
    }

    fn to_map_transport(&self) -> MapTransport {
        let mut t = MapTransport::new();
        t.insert("metadata/1.root.json", self.root_bytes.clone());
        t.insert("metadata/timestamp.json", self.ts_bytes.clone());
        if self.consistent_snapshot {
            t.insert("metadata/1.snapshot.json", self.snap_bytes.clone());
            t.insert("metadata/1.targets.json", self.targets_bytes.clone());
            let sha = hex::encode(Sha256::digest(&self.bundle_bytes));
            t.insert(
                format!("targets/{sha}.{}", self.target_name),
                self.bundle_bytes.clone(),
            );
        } else {
            t.insert("metadata/snapshot.json", self.snap_bytes.clone());
            t.insert("metadata/targets.json", self.targets_bytes.clone());
            t.insert(
                format!("targets/{}", self.target_name),
                self.bundle_bytes.clone(),
            );
        }
        t
    }

    fn trust_store(&self) -> RegistryTrustStore {
        let mut store = RegistryTrustStore::empty();
        store
            .add_official_pubkey(&self.root_sk.verifying_key().to_bytes())
            .expect("add root key");
        store
            .add_admin_pubkey(&self.bundle_sk.verifying_key().to_bytes())
            .expect("add bundle key");
        store
    }
}

// =========================================================================
// 1. OLPC Canonical JSON
// =========================================================================

#[test]
fn canonical_json_golden_vectors_and_utf8() {
    let val = json!({
        "z": 1,
        "a": [true, false, null, -42, 0, 999],
        "nested": {
            "b": "quote\"slash\\",
            "a": "привет 🌍 / slash-not-escaped"
        }
    });
    let bytes = canonical_json_bytes(&val).expect("canonical json");
    let expected = r#"{"a":[true,false,null,-42,0,999],"nested":{"a":"привет 🌍 / slash-not-escaped","b":"quote\"slash\\"},"z":1}"#;
    assert_eq!(String::from_utf8(bytes).expect("utf8"), expected);
}

#[test]
fn canonical_json_rejects_floats_and_control_chars() {
    for raw in ["1.5", "1.0", "{\"x\":0.0}", "[1e5]"] {
        let val: Value = serde_json::from_str(raw).expect("valid json");
        let err = canonical_json_bytes(&val).expect_err("float must be rejected");
        assert!(
            matches!(err, TufError::CanonicalJson(_)),
            "expected CanonicalJson for {raw}, got {err:?}"
        );
    }

    for byte in 0u8..=0x1Fu8 {
        let s = String::from(char::from(byte));
        let val_str = Value::String(s.clone());
        assert!(
            matches!(
                canonical_json_bytes(&val_str),
                Err(TufError::CanonicalJson(_))
            ),
            "control char 0x{byte:02x} in string value must fail"
        );
        let mut map = serde_json::Map::new();
        map.insert(s, Value::from(1));
        assert!(
            matches!(
                canonical_json_bytes(&Value::Object(map)),
                Err(TufError::CanonicalJson(_))
            ),
            "control char 0x{byte:02x} in object key must fail"
        );
    }
}

// =========================================================================
// 2. RFC 3339 UTC parser & formatter
// =========================================================================

#[test]
fn rfc3339_utc_parses_formats_and_validates_leap_years() {
    assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z").expect("epoch"), 0);
    assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");

    // Leap years 2000 and 2024
    let y2000 = parse_rfc3339_utc("2000-02-29T12:34:56Z").expect("2000 leap day");
    assert_eq!(format_rfc3339_utc(y2000), "2000-02-29T12:34:56Z");
    let y2024 = parse_rfc3339_utc("2024-02-29T23:59:59Z").expect("2024 leap day");
    assert_eq!(format_rfc3339_utc(y2024), "2024-02-29T23:59:59Z");

    // Non-leap century year 2100
    assert!(matches!(
        parse_rfc3339_utc("2100-02-29T00:00:00Z"),
        Err(TufError::InvalidTimestamp(_))
    ));
    let y2100 = parse_rfc3339_utc("2100-02-28T23:59:59Z").expect("2100-02-28");
    assert_eq!(format_rfc3339_utc(y2100 + 1), "2100-03-01T00:00:00Z");

    // Invalid formats, offsets, bounds
    for bad in [
        "2026-01-01T00:00:00+00:00",
        "2026-01-01 00:00:00Z",
        "2026-01-01T00:00:00.000Z",
        "2026-00-01T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:60Z",
        "1969-12-31T23:59:59Z",
    ] {
        assert!(
            matches!(parse_rfc3339_utc(bad), Err(TufError::InvalidTimestamp(_))),
            "expected InvalidTimestamp for '{bad}'"
        );
    }
}

// =========================================================================
// 3. Root rotation 1 -> 2 (expired) -> 3 (valid) for both consistent_snapshot modes
// =========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn root_rotation_1_to_2_expired_to_3_succeeds_in_both_consistent_modes() {
    for consistent_snapshot in [true, false] {
        let r1_sk = key(10);
        let r2_sk = key(11);
        let r3_sk = key(12);
        let ts_sk = key(13);
        let snap_sk = key(14);
        let targets_sk = key(15);

        let root1 = build_root_metadata(
            1,
            PAST_UNIX,
            consistent_snapshot,
            RoleKeys {
                keys: &[&r1_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&ts_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&snap_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&targets_sk],
                threshold: 1,
            },
        )
        .expect("root1");
        let root1_bytes = sign_metadata(root1, &[&r1_sk]).expect("sign root1");

        // Intermediate 2.root.json is EXPIRED (PAST_UNIX), signed by r1 and r2
        let root2 = build_root_metadata(
            2,
            PAST_UNIX,
            consistent_snapshot,
            RoleKeys {
                keys: &[&r2_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&ts_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&snap_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&targets_sk],
                threshold: 1,
            },
        )
        .expect("root2");
        let root2_bytes = sign_metadata(root2, &[&r1_sk, &r2_sk]).expect("sign root2");

        // Final 3.root.json is VALID (FUTURE_UNIX), signed by r2 and r3
        let root3 = build_root_metadata(
            3,
            FUTURE_UNIX,
            consistent_snapshot,
            RoleKeys {
                keys: &[&r3_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&ts_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&snap_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&targets_sk],
                threshold: 1,
            },
        )
        .expect("root3");
        let root3_bytes = sign_metadata(root3, &[&r2_sk, &r3_sk]).expect("sign root3");

        let targets = build_targets_metadata(1, FUTURE_UNIX, BTreeMap::new());
        let targets_bytes = sign_metadata(targets, &[&targets_sk]).expect("sign targets");
        let snap = build_snapshot_metadata(1, FUTURE_UNIX, 1, &targets_bytes);
        let snap_bytes = sign_metadata(snap, &[&snap_sk]).expect("sign snap");
        let ts = build_timestamp_metadata(1, FUTURE_UNIX, 1, &snap_bytes);
        let ts_bytes = sign_metadata(ts, &[&ts_sk]).expect("sign ts");

        let tmp = tempfile::TempDir::new().expect("tempdir");
        write_static_repo(
            tmp.path(),
            consistent_snapshot,
            &[
                (1, root1_bytes.as_slice()),
                (2, root2_bytes.as_slice()),
                (3, root3_bytes.as_slice()),
            ],
            &ts_bytes,
            1,
            &snap_bytes,
            1,
            &targets_bytes,
            &[],
        )
        .expect("write static repo");

        let transport = FileTufTransport::new(tmp.path());
        let mut trust = RegistryTrustStore::empty();
        trust
            .add_official_pubkey(&r1_sk.verifying_key().to_bytes())
            .expect("add r1");

        let mut client = TufClient::from_bootstrap_root(root1_bytes, &trust, None, false)
            .expect("bootstrap root1");
        let bundle = client
            .refresh(&transport, NOW_UNIX)
            .expect("rotation 1->2->3 should succeed");
        assert_eq!(bundle.root.version, 3);
        assert_eq!(bundle.root.consistent_snapshot, consistent_snapshot);
        assert_eq!(client.root().version, 3);
    }
}

// =========================================================================
// 4. Rollback of timestamp, snapshot, targets, and snapshot.meta
// =========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn rollback_detected_for_timestamp_snapshot_targets_and_snapshot_meta() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();

    // Start with version 2 for targets, snapshot, timestamp
    let targets_v2 = build_targets_metadata(2, FUTURE_UNIX, BTreeMap::new());
    let targets_v2_bytes = sign_metadata(targets_v2, &[&fixture.targets_sk]).expect("sign t2");
    let mut snap_v2 = build_snapshot_metadata(2, FUTURE_UNIX, 2, &targets_v2_bytes);
    snap_v2.meta.insert(
        String::from("extra.json"),
        SnapshotMetaFile {
            version: 5,
            length: 10,
            hashes: TufHashes {
                sha256: hex::encode(Sha256::digest(b"0123456789")),
            },
        },
    );
    let snap_v2_bytes = sign_metadata(snap_v2, &[&fixture.snap_sk]).expect("sign s2");
    let ts_v2 = build_timestamp_metadata(2, FUTURE_UNIX, 2, &snap_v2_bytes);
    let ts_v2_bytes = sign_metadata(ts_v2, &[&fixture.ts_sk]).expect("sign ts2");

    let mut transport = MapTransport::new();
    transport.insert("metadata/1.root.json", fixture.root_bytes.clone());
    transport.insert("metadata/timestamp.json", ts_v2_bytes.clone());
    transport.insert("metadata/2.snapshot.json", snap_v2_bytes.clone());
    transport.insert("metadata/2.targets.json", targets_v2_bytes.clone());

    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    client.refresh(&transport, NOW_UNIX).expect("initial v2");

    // 4a. Timestamp rollback (v2 -> v1)
    let mut t_ts_rb = transport;
    let ts_v1 = build_timestamp_metadata(1, FUTURE_UNIX, 2, &snap_v2_bytes);
    t_ts_rb.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_v1, &[&fixture.ts_sk]).expect("ts1"),
    );
    assert!(matches!(
        client.refresh(&t_ts_rb, NOW_UNIX),
        Err(TufError::RollbackDetected { .. })
    ));

    // 4b. Snapshot rollback (ts v3 points to snapshot v1)
    let snap_v1 = build_snapshot_metadata(1, FUTURE_UNIX, 2, &targets_v2_bytes);
    let snap_v1_bytes = sign_metadata(snap_v1, &[&fixture.snap_sk]).expect("s1");
    let ts_v3_rb_snap = build_timestamp_metadata(3, FUTURE_UNIX, 1, &snap_v1_bytes);
    let mut t_snap_rb = MapTransport::new();
    t_snap_rb.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_v3_rb_snap, &[&fixture.ts_sk]).expect("ts3"),
    );
    t_snap_rb.insert("metadata/1.snapshot.json", snap_v1_bytes);
    t_snap_rb.insert("metadata/2.targets.json", targets_v2_bytes.clone());
    assert!(matches!(
        client.refresh(&t_snap_rb, NOW_UNIX),
        Err(TufError::RollbackDetected { .. })
    ));

    // 4c. Snapshot meta rollback (extra.json version 5 -> 4)
    let mut snap_v3_meta_rb = build_snapshot_metadata(3, FUTURE_UNIX, 2, &targets_v2_bytes);
    snap_v3_meta_rb.meta.insert(
        String::from("extra.json"),
        SnapshotMetaFile {
            version: 4,
            length: 10,
            hashes: TufHashes {
                sha256: hex::encode(Sha256::digest(b"0123456789")),
            },
        },
    );
    let snap_v3_meta_rb_bytes = sign_metadata(snap_v3_meta_rb, &[&fixture.snap_sk]).expect("s3");
    let ts_v3 = build_timestamp_metadata(3, FUTURE_UNIX, 3, &snap_v3_meta_rb_bytes);
    let mut t_meta_rb = MapTransport::new();
    t_meta_rb.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_v3, &[&fixture.ts_sk]).expect("ts3"),
    );
    t_meta_rb.insert("metadata/3.snapshot.json", snap_v3_meta_rb_bytes);
    t_meta_rb.insert("metadata/2.targets.json", targets_v2_bytes.clone());
    assert!(matches!(
        client.refresh(&t_meta_rb, NOW_UNIX),
        Err(TufError::RollbackDetected { .. })
    ));

    // 4d. Snapshot meta removal (extra.json dropped)
    let snap_v3_removed = build_snapshot_metadata(3, FUTURE_UNIX, 2, &targets_v2_bytes);
    let snap_v3_removed_bytes = sign_metadata(snap_v3_removed, &[&fixture.snap_sk]).expect("s3r");
    let ts_v3_rem = build_timestamp_metadata(3, FUTURE_UNIX, 3, &snap_v3_removed_bytes);
    let mut t_meta_rem = MapTransport::new();
    t_meta_rem.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_v3_rem, &[&fixture.ts_sk]).expect("ts3r"),
    );
    t_meta_rem.insert("metadata/3.snapshot.json", snap_v3_removed_bytes);
    t_meta_rem.insert("metadata/2.targets.json", targets_v2_bytes);
    assert!(matches!(
        client.refresh(&t_meta_rem, NOW_UNIX),
        Err(TufError::SnapshotMetaRemoved { .. })
    ));

    // 4e. Targets rollback (v2 -> v1)
    let targets_v1 = build_targets_metadata(1, FUTURE_UNIX, BTreeMap::new());
    let targets_v1_bytes = sign_metadata(targets_v1, &[&fixture.targets_sk]).expect("t1");
    let mut snap_v3_t_rb = build_snapshot_metadata(3, FUTURE_UNIX, 1, &targets_v1_bytes);
    snap_v3_t_rb.meta.insert(
        String::from("extra.json"),
        SnapshotMetaFile {
            version: 5,
            length: 10,
            hashes: TufHashes {
                sha256: hex::encode(Sha256::digest(b"0123456789")),
            },
        },
    );
    let snap_v3_t_rb_bytes = sign_metadata(snap_v3_t_rb, &[&fixture.snap_sk]).expect("s3t");
    let ts_v3_t_rb = build_timestamp_metadata(3, FUTURE_UNIX, 3, &snap_v3_t_rb_bytes);
    let mut t_targets_rb = MapTransport::new();
    t_targets_rb.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_v3_t_rb, &[&fixture.ts_sk]).expect("ts3t"),
    );
    t_targets_rb.insert("metadata/3.snapshot.json", snap_v3_t_rb_bytes);
    t_targets_rb.insert("metadata/1.targets.json", targets_v1_bytes);
    assert!(matches!(
        client.refresh(&t_targets_rb, NOW_UNIX),
        Err(TufError::RollbackDetected { .. })
    ));

    // Cached state must remain intact at v2 after all failed refreshes
    assert_eq!(client.timestamp().expect("ts").version, 2);
    assert_eq!(client.snapshot().expect("snap").version, 2);
    assert_eq!(client.targets().expect("targets").version, 2);
}

// =========================================================================
// 5. Freeze / expiry for root, timestamp, snapshot, targets
// =========================================================================

#[test]
fn expired_root_timestamp_snapshot_and_targets_are_rejected() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();

    // 5a. Expired final root
    let exp_root = build_root_metadata(
        1,
        PAST_UNIX,
        true,
        RoleKeys {
            keys: &[&fixture.root_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.ts_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.snap_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.targets_sk],
            threshold: 1,
        },
    )
    .expect("exp root");
    let exp_root_bytes = sign_metadata(exp_root, &[&fixture.root_sk]).expect("sign");
    let mut client_exp_root =
        TufClient::from_bootstrap_root(exp_root_bytes, &trust, None, false).expect("bootstrap");
    assert!(matches!(
        client_exp_root.refresh(&fixture.to_map_transport(), NOW_UNIX),
        Err(TufError::MetadataExpired { ref role, .. }) if role == "root"
    ));

    // 5b. Expired timestamp
    let mut t = fixture.to_map_transport();
    let exp_ts = build_timestamp_metadata(1, PAST_UNIX, 1, &fixture.snap_bytes);
    t.insert(
        "metadata/timestamp.json",
        sign_metadata(exp_ts, &[&fixture.ts_sk]).expect("sign"),
    );
    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    assert!(matches!(
        client.refresh(&t, NOW_UNIX),
        Err(TufError::MetadataExpired { ref role, .. }) if role == "timestamp"
    ));

    // 5c. Expired snapshot.expires
    let exp_snap = build_snapshot_metadata(1, PAST_UNIX, 1, &fixture.targets_bytes);
    let exp_snap_bytes = sign_metadata(exp_snap, &[&fixture.snap_sk]).expect("sign");
    let ts_for_exp_snap = build_timestamp_metadata(1, FUTURE_UNIX, 1, &exp_snap_bytes);
    let mut t_snap = fixture.to_map_transport();
    t_snap.insert("metadata/1.snapshot.json", exp_snap_bytes);
    t_snap.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_for_exp_snap, &[&fixture.ts_sk]).expect("sign"),
    );
    assert!(matches!(
        client.refresh(&t_snap, NOW_UNIX),
        Err(TufError::MetadataExpired { ref role, .. }) if role == "snapshot"
    ));

    // 5d. Expired targets
    let exp_targets = build_targets_metadata(1, PAST_UNIX, BTreeMap::new());
    let exp_targets_bytes = sign_metadata(exp_targets, &[&fixture.targets_sk]).expect("sign");
    let snap_for_exp_t = build_snapshot_metadata(1, FUTURE_UNIX, 1, &exp_targets_bytes);
    let snap_for_exp_t_bytes = sign_metadata(snap_for_exp_t, &[&fixture.snap_sk]).expect("sign");
    let ts_for_exp_t = build_timestamp_metadata(1, FUTURE_UNIX, 1, &snap_for_exp_t_bytes);
    let mut t_targets = MapTransport::new();
    t_targets.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_for_exp_t, &[&fixture.ts_sk]).expect("sign"),
    );
    t_targets.insert("metadata/1.snapshot.json", snap_for_exp_t_bytes);
    t_targets.insert("metadata/1.targets.json", exp_targets_bytes);
    assert!(matches!(
        client.refresh(&t_targets, NOW_UNIX),
        Err(TufError::MetadataExpired { ref role, .. }) if role == "targets"
    ));
}

// =========================================================================
// 6. Cache reset of timestamp/snapshot on keyids change AND on threshold change
// =========================================================================

#[test]
fn root_rotation_resets_timestamp_and_snapshot_cache_on_keyids_or_threshold_change() {
    for change_threshold_only in [false, true] {
        let root_sk = key(20);
        let ts_sk1 = key(21);
        let ts_sk2 = key(22);
        let snap_sk = key(23);
        let targets_sk = key(24);

        // Initial root v1 with ts keys [ts_sk1, ts_sk2], threshold 1
        let root1 = build_root_metadata(
            1,
            FUTURE_UNIX,
            true,
            RoleKeys {
                keys: &[&root_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&ts_sk1, &ts_sk2],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&snap_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&targets_sk],
                threshold: 1,
            },
        )
        .expect("root1");
        let root1_bytes = sign_metadata(root1, &[&root_sk]).expect("sign r1");

        // Initial metadata at high version (ts=5, snap=5, targets=1)
        let targets_v1 = build_targets_metadata(1, FUTURE_UNIX, BTreeMap::new());
        let targets_v1_bytes = sign_metadata(targets_v1, &[&targets_sk]).expect("t1");
        let snap_v5 = build_snapshot_metadata(5, FUTURE_UNIX, 1, &targets_v1_bytes);
        let snap_v5_bytes = sign_metadata(snap_v5, &[&snap_sk]).expect("s5");
        let ts_v5 = build_timestamp_metadata(5, FUTURE_UNIX, 5, &snap_v5_bytes);
        let ts_v5_bytes = sign_metadata(ts_v5, &[&ts_sk1]).expect("ts5");

        let mut t1 = MapTransport::new();
        t1.insert("metadata/timestamp.json", ts_v5_bytes);
        t1.insert("metadata/5.snapshot.json", snap_v5_bytes);
        t1.insert("metadata/1.targets.json", targets_v1_bytes.clone());

        let mut trust = RegistryTrustStore::empty();
        trust
            .add_official_pubkey(&root_sk.verifying_key().to_bytes())
            .expect("add");
        let mut client =
            TufClient::from_bootstrap_root(root1_bytes, &trust, None, false).expect("bootstrap");
        client.refresh(&t1, NOW_UNIX).expect("initial v5");

        // Root v2 either changes timestamp keyids OR changes timestamp threshold (1 -> 2)
        let ts_role_v2 = if change_threshold_only {
            RoleKeys {
                keys: &[&ts_sk1, &ts_sk2],
                threshold: 2,
            }
        } else {
            RoleKeys {
                keys: &[&ts_sk2],
                threshold: 1,
            }
        };
        let root2 = build_root_metadata(
            2,
            FUTURE_UNIX,
            true,
            RoleKeys {
                keys: &[&root_sk],
                threshold: 1,
            },
            ts_role_v2,
            RoleKeys {
                keys: &[&snap_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&targets_sk],
                threshold: 1,
            },
        )
        .expect("root2");
        let root2_bytes = sign_metadata(root2, &[&root_sk]).expect("sign r2");

        // New timestamp & snapshot restart at version 1 (would be RollbackDetected if cache was NOT reset!)
        let snap_v1 = build_snapshot_metadata(1, FUTURE_UNIX, 1, &targets_v1_bytes);
        let snap_v1_bytes = sign_metadata(snap_v1, &[&snap_sk]).expect("s1");
        let ts_v1 = build_timestamp_metadata(1, FUTURE_UNIX, 1, &snap_v1_bytes);
        let ts_v1_bytes = if change_threshold_only {
            sign_metadata(ts_v1, &[&ts_sk1, &ts_sk2]).expect("ts1 threshold 2")
        } else {
            sign_metadata(ts_v1, &[&ts_sk2]).expect("ts1 new key")
        };

        let mut t2 = MapTransport::new();
        t2.insert("metadata/2.root.json", root2_bytes);
        t2.insert("metadata/timestamp.json", ts_v1_bytes);
        t2.insert("metadata/1.snapshot.json", snap_v1_bytes);
        t2.insert("metadata/1.targets.json", targets_v1_bytes);

        let bundle = client
            .refresh(&t2, NOW_UNIX)
            .expect("cache reset must allow ts/snap v1 after key/threshold rotation");
        assert_eq!(bundle.root.version, 2);
        assert_eq!(bundle.timestamp.version, 1);
        assert_eq!(bundle.snapshot.version, 1);
    }
}

// =========================================================================
// 7. Tampered _type, spec_version, length, sha256
// =========================================================================

#[test]
fn rejects_tampered_type_spec_version_length_and_sha256() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();
    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");

    // 7a. Wrong _type on timestamp
    let mut ts_bad_type = build_timestamp_metadata(1, FUTURE_UNIX, 1, &fixture.snap_bytes);
    ts_bad_type.role_type = String::from("snapshot");
    let mut t = fixture.to_map_transport();
    t.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_bad_type, &[&fixture.ts_sk]).expect("sign"),
    );
    assert!(matches!(
        client.refresh(&t, NOW_UNIX),
        Err(TufError::InvalidMetadata { .. })
    ));

    // 7b. Unsupported spec_version 2.0.0
    let mut ts_bad_spec = build_timestamp_metadata(1, FUTURE_UNIX, 1, &fixture.snap_bytes);
    ts_bad_spec.spec_version = String::from("2.0.0");
    let mut t2 = fixture.to_map_transport();
    t2.insert(
        "metadata/timestamp.json",
        sign_metadata(ts_bad_spec, &[&fixture.ts_sk]).expect("sign"),
    );
    assert!(matches!(
        client.refresh(&t2, NOW_UNIX),
        Err(TufError::InvalidMetadata { .. })
    ));

    // 7c. Snapshot length mismatch
    let mut t3 = fixture.to_map_transport();
    let mut tampered_snap = fixture.snap_bytes.clone();
    tampered_snap.push(b' ');
    t3.insert("metadata/1.snapshot.json", tampered_snap);
    assert!(matches!(
        client.refresh(&t3, NOW_UNIX),
        Err(TufError::LengthMismatch { .. })
    ));

    // 7d. Snapshot sha256 mismatch (same length, flipped byte)
    let mut t4 = fixture.to_map_transport();
    let mut flipped_snap = fixture.snap_bytes.clone();
    if let Some(last) = flipped_snap.last_mut() {
        *last ^= 0x01;
    }
    t4.insert("metadata/1.snapshot.json", flipped_snap);
    assert!(matches!(
        client.refresh(&t4, NOW_UNIX),
        Err(TufError::HashMismatch { .. })
    ));

    // 7e. Targets sha256 mismatch
    let mut t5 = fixture.to_map_transport();
    let mut flipped_targets = fixture.targets_bytes.clone();
    if let Some(last) = flipped_targets.last_mut() {
        *last ^= 0x01;
    }
    t5.insert("metadata/1.targets.json", flipped_targets);
    assert!(matches!(
        client.refresh(&t5, NOW_UNIX),
        Err(TufError::HashMismatch { .. })
    ));

    // 7f. Target .adsbundle sha256 mismatch
    let good_t = fixture.to_map_transport();
    client.refresh(&good_t, NOW_UNIX).expect("valid refresh");
    let mut bad_target_t = fixture.to_map_transport();
    let sha = hex::encode(Sha256::digest(&fixture.bundle_bytes));
    let mut corrupted_bundle = fixture.bundle_bytes.clone();
    corrupted_bundle[0] ^= 0xFF;
    bad_target_t.insert(
        format!("targets/{sha}.{}", fixture.target_name),
        corrupted_bundle,
    );
    let tmp = tempfile::TempDir::new().expect("tmp");
    assert!(matches!(
        client.fetch_and_install_target(
            &fixture.target_name,
            &bad_target_t,
            &tmp.path().join("modules"),
            &tmp.path().join("staging"),
            &trust,
            &BundleStreamLimits::default(),
            NOW_UNIX,
        ),
        Err(TufError::HashMismatch { .. })
    ));
}

// =========================================================================
// 8. Duplicate keyid, root version gap, MAX_ROOT_ROTATIONS, threshold errors
// =========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn rejects_duplicate_keyid_version_gap_max_rotations_and_threshold_violations() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();

    // 8a. Duplicate keyid in signatures
    let mut ts_val: Value = serde_json::from_slice(&fixture.ts_bytes).expect("json");
    let first_sig = ts_val["signatures"][0].clone();
    ts_val["signatures"]
        .as_array_mut()
        .expect("sigs")
        .push(first_sig);
    let mut t_dup = fixture.to_map_transport();
    t_dup.insert(
        "metadata/timestamp.json",
        serde_json::to_vec(&ts_val).expect("vec"),
    );
    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    assert!(matches!(
        client.refresh(&t_dup, NOW_UNIX),
        Err(TufError::DuplicateKeyId { .. })
    ));

    // 8b. Root version gap: 2.root.json claims version 3
    let root_gap = build_root_metadata(
        3,
        FUTURE_UNIX,
        true,
        RoleKeys {
            keys: &[&fixture.root_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.ts_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.snap_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.targets_sk],
            threshold: 1,
        },
    )
    .expect("root gap");
    let mut t_gap = fixture.to_map_transport();
    t_gap.insert(
        "metadata/2.root.json",
        sign_metadata(root_gap, &[&fixture.root_sk]).expect("sign"),
    );
    assert!(matches!(
        client.refresh(&t_gap, NOW_UNIX),
        Err(TufError::RootVersionGap {
            expected: 2,
            found: 3
        })
    ));

    // 8c. Exceeding MAX_ROOT_ROTATIONS (33 rotations available: 2..=34)
    let mut t_many = fixture.to_map_transport();
    for v in 2..=(MAX_ROOT_ROTATIONS as u64 + 2) {
        let rv = build_root_metadata(
            v,
            FUTURE_UNIX,
            true,
            RoleKeys {
                keys: &[&fixture.root_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&fixture.ts_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&fixture.snap_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&fixture.targets_sk],
                threshold: 1,
            },
        )
        .expect("rv");
        t_many.insert(
            format!("metadata/{v}.root.json"),
            sign_metadata(rv, &[&fixture.root_sk]).expect("sign"),
        );
    }
    assert!(matches!(
        client.refresh(&t_many, NOW_UNIX),
        Err(TufError::MaxRootRotationsExceeded {
            max: MAX_ROOT_ROTATIONS
        })
    ));

    // 8d. Threshold == 0
    let mut root_zero = build_root_metadata(
        1,
        FUTURE_UNIX,
        true,
        RoleKeys {
            keys: &[&fixture.root_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.ts_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.snap_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.targets_sk],
            threshold: 1,
        },
    )
    .expect("root");
    root_zero.roles.timestamp.threshold = 0;
    let root_zero_bytes = sign_metadata(root_zero, &[&fixture.root_sk]).expect("sign");
    assert!(matches!(
        verify_bootstrap_root(&root_zero_bytes, &trust, None, false),
        Err(TufError::InvalidThreshold { threshold: 0, .. })
    ));

    // 8e. Insufficient threshold (threshold 2 with only 1 valid signature)
    let root_sk2 = key(99);
    let root_t2 = build_root_metadata(
        1,
        FUTURE_UNIX,
        true,
        RoleKeys {
            keys: &[&fixture.root_sk, &root_sk2],
            threshold: 2,
        },
        RoleKeys {
            keys: &[&fixture.ts_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.snap_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.targets_sk],
            threshold: 1,
        },
    )
    .expect("root t2");
    let root_t2_bytes = sign_metadata(root_t2, &[&fixture.root_sk]).expect("sign with 1");
    assert!(matches!(
        verify_bootstrap_root(&root_t2_bytes, &trust, None, false),
        Err(TufError::InsufficientSignatures {
            valid: 1,
            threshold: 2,
            ..
        })
    ));

    // 8f. KeyId mismatch in root.keys
    let mut root_bad_kid = build_root_metadata(
        1,
        FUTURE_UNIX,
        true,
        RoleKeys {
            keys: &[&fixture.root_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.ts_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.snap_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.targets_sk],
            threshold: 1,
        },
    )
    .expect("root");
    let fake_kid = "0".repeat(64);
    let spec = key_spec_from_signing_key(&fixture.root_sk);
    let real_kid = compute_keyid(&spec).expect("kid");
    assert_ne!(real_kid, fake_kid);
    root_bad_kid.keys.insert(fake_kid, spec);
    let root_bad_kid_bytes = sign_metadata(root_bad_kid, &[&fixture.root_sk]).expect("sign");
    assert!(matches!(
        verify_bootstrap_root(&root_bad_kid_bytes, &trust, None, false),
        Err(TufError::KeyIdMismatch { .. })
    ));
}

// =========================================================================
// 9. Path traversal in target name (0 transport calls) & FileTufTransport symlink/traversal
// =========================================================================

#[test]
fn target_name_validation_rejects_traversal_before_transport_call() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();
    let t = fixture.to_map_transport();
    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes, &trust, None, false).expect("bootstrap");
    client.refresh(&t, NOW_UNIX).expect("refresh");

    let calls_before = t.call_count();
    let tmp = tempfile::TempDir::new().expect("tmp");

    for bad_name in [
        "../evil.adsbundle",
        "a/b.adsbundle",
        "a\\b.adsbundle",
        "evil.tar",
        ".adsbundle",
        "..",
        "",
        "foo:bar.adsbundle",
    ] {
        assert!(matches!(
            validate_target_name(bad_name),
            Err(TufError::UnsafeTargetName(_))
        ));
        let err = client
            .fetch_and_install_target(
                bad_name,
                &t,
                &tmp.path().join("modules"),
                &tmp.path().join("staging"),
                &trust,
                &BundleStreamLimits::default(),
                NOW_UNIX,
            )
            .expect_err("unsafe target must fail");
        assert!(matches!(err, TufError::UnsafeTargetName(_)));
    }

    assert_eq!(
        t.call_count(),
        calls_before,
        "transport must NOT be invoked for unsafe target names"
    );
}

#[test]
fn file_tuf_transport_rejects_traversal_and_symlinks() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(repo_dir.join("metadata")).expect("mkdir");
    let outside = tmp.path().join("secret.txt");
    std::fs::write(&outside, b"top-secret").expect("write secret");

    let transport = FileTufTransport::new(&repo_dir);
    for bad in [
        "../secret.txt",
        "/etc/passwd",
        "metadata/../../secret.txt",
        "metadata\\timestamp.json",
        "",
    ] {
        assert!(
            matches!(
                transport.fetch_metadata(bad, 1024),
                Err(TufError::Transport(_))
            ),
            "expected Transport error for '{bad}'"
        );
    }

    #[cfg(unix)]
    {
        let link_path = repo_dir.join("metadata/timestamp.json");
        std::os::unix::fs::symlink(&outside, &link_path).expect("symlink");
        assert!(matches!(
            transport.fetch_metadata("metadata/timestamp.json", 1024),
            Err(TufError::Transport(_))
        ));
    }
}

// =========================================================================
// 10. Role size limits
// =========================================================================

#[test]
fn enforces_role_size_limits() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    std::fs::create_dir_all(tmp.path().join("metadata")).expect("mkdir");
    let oversized_ts = vec![b' '; MAX_TIMESTAMP_BYTES + 1];
    std::fs::write(tmp.path().join("metadata/timestamp.json"), &oversized_ts).expect("write");

    let transport = FileTufTransport::new(tmp.path());
    assert!(matches!(
        transport.fetch_metadata("metadata/timestamp.json", MAX_TIMESTAMP_BYTES),
        Err(TufError::SizeLimitExceeded { .. })
    ));

    let oversized_root = vec![b' '; MAX_ROOT_BYTES + 1];
    assert!(matches!(
        verify_bootstrap_root(&oversized_root, &RegistryTrustStore::empty(), None, true),
        Err(TufError::SizeLimitExceeded { .. })
    ));
}

// =========================================================================
// 11. Double verification: index.sig mismatch & custom metadata mismatch
// =========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn target_install_enforces_bundle_signature_and_custom_metadata_match() {
    let fixture = TestRepoFixture::build(true);
    let full_trust = fixture.trust_store();
    let t = fixture.to_map_transport();

    // Happy path: both TUF and .adsbundle index.sig + custom metadata match
    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &full_trust, None, false)
            .expect("bootstrap");
    client.refresh(&t, NOW_UNIX).expect("refresh");

    let tmp_ok = tempfile::TempDir::new().expect("tmp ok");
    let modules_ok = tmp_ok.path().join("modules");
    let staging_ok = tmp_ok.path().join("staging");
    let installed = client
        .fetch_and_install_target(
            &fixture.target_name,
            &t,
            &modules_ok,
            &staging_ok,
            &full_trust,
            &BundleStreamLimits::default(),
            NOW_UNIX,
        )
        .expect("happy path install");
    assert_eq!(installed.index.modules.len(), 1);
    assert!(modules_ok.join("my-validator/libmy_validator.so").exists());
    // Staging directory should not have leftover temp files
    assert_eq!(
        std::fs::read_dir(&staging_ok)
            .expect("read staging")
            .count(),
        0
    );

    // 11a. Trust store trusts root_sk, but NOT bundle_sk -> index.sig fails, modules_dir stays clean
    let mut root_only_trust = RegistryTrustStore::empty();
    root_only_trust
        .add_official_pubkey(&fixture.root_sk.verifying_key().to_bytes())
        .expect("add root");
    let tmp_bad_sig = tempfile::TempDir::new().expect("tmp bad sig");
    let modules_bad_sig = tmp_bad_sig.path().join("modules");
    let staging_bad_sig = tmp_bad_sig.path().join("staging");
    let err = client
        .fetch_and_install_target(
            &fixture.target_name,
            &t,
            &modules_bad_sig,
            &staging_bad_sig,
            &root_only_trust,
            &BundleStreamLimits::default(),
            NOW_UNIX,
        )
        .expect_err("untrusted index.sig must fail");
    assert!(matches!(err, TufError::Bundle(_)));
    assert!(!modules_bad_sig.exists());
    assert_eq!(
        std::fs::read_dir(&staging_bad_sig)
            .expect("read staging")
            .count(),
        0
    );

    // 11b. targets.json custom claims version 2.0.0 while verified index.json has 1.0.0
    let wrong_custom = TargetBundleCustom {
        modules: vec![TufModuleDescriptor {
            id: String::from("my-validator"),
            version: Version::new(2, 0, 0),
            kind: PluginKind::Validator,
            abi: PluginAbi::NativeCAbi,
            target_triple: String::from("x86_64-unknown-linux-gnu"),
            requires_core: VersionReq::parse(">=1.0.0").expect("req"),
        }],
    };
    let mut targets_map = BTreeMap::new();
    targets_map.insert(
        fixture.target_name.clone(),
        target_file_meta_from_bytes(&fixture.bundle_bytes, Some(wrong_custom)),
    );
    let targets = build_targets_metadata(2, FUTURE_UNIX, targets_map);
    let targets_bytes = sign_metadata(targets, &[&fixture.targets_sk]).expect("t2");
    let snap = build_snapshot_metadata(2, FUTURE_UNIX, 2, &targets_bytes);
    let snap_bytes = sign_metadata(snap, &[&fixture.snap_sk]).expect("s2");
    let ts = build_timestamp_metadata(2, FUTURE_UNIX, 2, &snap_bytes);
    let ts_bytes = sign_metadata(ts, &[&fixture.ts_sk]).expect("ts2");

    let mut t_mismatch = MapTransport::new();
    t_mismatch.insert("metadata/timestamp.json", ts_bytes);
    t_mismatch.insert("metadata/2.snapshot.json", snap_bytes);
    t_mismatch.insert("metadata/2.targets.json", targets_bytes);
    let sha = hex::encode(Sha256::digest(&fixture.bundle_bytes));
    t_mismatch.insert(
        format!("targets/{sha}.{}", fixture.target_name),
        fixture.bundle_bytes.clone(),
    );

    client.refresh(&t_mismatch, NOW_UNIX).expect("refresh v2");
    let tmp_mm = tempfile::TempDir::new().expect("tmp mm");
    let modules_mm = tmp_mm.path().join("modules");
    let staging_mm = tmp_mm.path().join("staging");
    let err = client
        .fetch_and_install_target(
            &fixture.target_name,
            &t_mismatch,
            &modules_mm,
            &staging_mm,
            &full_trust,
            &BundleStreamLimits::default(),
            NOW_UNIX,
        )
        .expect_err("custom metadata mismatch must fail before install");
    assert!(matches!(err, TufError::BundleMetadataMismatch(_)));
    assert!(!modules_mm.exists());
    assert_eq!(
        std::fs::read_dir(&staging_mm)
            .expect("read staging")
            .count(),
        0
    );
}

// =========================================================================
// 12. Bootstrap root authorization & RegistryTrustStore::contains_verifying_key_bytes
// =========================================================================

#[test]
fn bootstrap_root_requires_trust_anchor_or_explicit_pubkey_or_unverified_flag() {
    let fixture = TestRepoFixture::build(true);
    let root_pk = fixture.root_sk.verifying_key().to_bytes();
    let other_pk = key(77).verifying_key().to_bytes();

    let empty_store = RegistryTrustStore::empty();
    assert!(!empty_store.contains_verifying_key_bytes(&root_pk));

    // Fails when neither trust_store nor explicit_pubkey matches and trust_root_unverified=false
    assert!(matches!(
        verify_bootstrap_root(&fixture.root_bytes, &empty_store, None, false),
        Err(TufError::UnauthorizedBootstrapRoot(_))
    ));
    assert!(matches!(
        verify_bootstrap_root(&fixture.root_bytes, &empty_store, Some(&other_pk), false),
        Err(TufError::UnauthorizedBootstrapRoot(_))
    ));

    // Succeeds with explicit_pubkey
    let root = verify_bootstrap_root(&fixture.root_bytes, &empty_store, Some(&root_pk), false)
        .expect("explicit pubkey authorizes bootstrap");
    assert_eq!(root.version, 1);

    // Succeeds with trust_store official or admin key
    let mut admin_store = RegistryTrustStore::empty();
    admin_store.add_admin_pubkey(&root_pk).expect("add admin");
    assert!(admin_store.contains_verifying_key_bytes(&root_pk));
    assert!(!admin_store.contains_verifying_key_bytes(&other_pk));
    verify_bootstrap_root(&fixture.root_bytes, &admin_store, None, false)
        .expect("admin key in trust store authorizes bootstrap");

    // Succeeds with trust_root_unverified=true (still requires valid self-signature)
    verify_bootstrap_root(&fixture.root_bytes, &empty_store, None, true)
        .expect("trust_root_unverified allows self-signed root");

    // Even with trust_root_unverified=true, invalid signature must still fail
    let mut bad_sig_val: Value = serde_json::from_slice(&fixture.root_bytes).expect("json");
    bad_sig_val["signatures"] = serde_json::to_value(vec![TufSignature {
        keyid: bad_sig_val["signatures"][0]["keyid"]
            .as_str()
            .expect("kid")
            .to_owned(),
        sig: "00".repeat(64),
    }])
    .expect("sigs");
    let bad_sig_bytes = serde_json::to_vec(&bad_sig_val).expect("vec");
    assert!(matches!(
        verify_bootstrap_root(&bad_sig_bytes, &empty_store, None, true),
        Err(TufError::InsufficientSignatures { .. })
    ));
}

// =========================================================================
// 13. Cached bundle full-chain verification (F1)
// =========================================================================

#[test]
fn from_cached_bundle_verifies_all_four_roles_and_rejects_mismatch() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();
    let t = fixture.to_map_transport();

    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    let valid_bundle = client.refresh(&t, NOW_UNIX).expect("refresh");

    // Valid cached bundle restores cleanly
    let restored = TufClient::from_cached_bundle(valid_bundle.clone()).expect("restore valid");
    assert_eq!(restored.root().version, 1);
    assert_eq!(restored.targets().expect("targets").version, 1);

    // Tampered timestamp signature in raw bytes must be rejected
    let mut bad_ts = valid_bundle.clone();
    let mut ts_val: Value = serde_json::from_slice(&bad_ts.raw.timestamp).expect("ts json");
    ts_val["signatures"][0]["sig"] = json!("00".repeat(64));
    bad_ts.raw.timestamp = serde_json::to_vec(&ts_val).expect("ts vec");
    assert!(matches!(
        TufClient::from_cached_bundle(bad_ts),
        Err(TufError::InsufficientSignatures { .. })
    ));

    // Tampered snapshot bytes must fail hash/length verification against timestamp
    let mut bad_snap = valid_bundle.clone();
    bad_snap.raw.snapshot.push(b' ');
    assert!(matches!(
        TufClient::from_cached_bundle(bad_snap),
        Err(TufError::LengthMismatch { .. })
    ));

    // Tampered targets bytes must fail hash/length verification against snapshot
    let mut bad_targets = valid_bundle.clone();
    bad_targets.raw.targets.push(b' ');
    assert!(matches!(
        TufClient::from_cached_bundle(bad_targets),
        Err(TufError::LengthMismatch { .. })
    ));

    // Mismatched parsed struct vs raw bytes must be rejected
    let mut mismatched_parsed = valid_bundle.clone();
    mismatched_parsed.targets.version = 99;
    assert!(matches!(
        TufClient::from_cached_bundle(mismatched_parsed),
        Err(TufError::InvalidMetadata { .. })
    ));

    // Expired cached bundle (v1) can still be loaded so refresh to fresh v2 repo succeeds
    let expired_targets = build_targets_metadata(1, PAST_UNIX, BTreeMap::new());
    let expired_targets_bytes = sign_metadata(expired_targets, &[&fixture.targets_sk]).expect("t");
    let expired_snap = build_snapshot_metadata(1, PAST_UNIX, 1, &expired_targets_bytes);
    let expired_snap_bytes = sign_metadata(expired_snap, &[&fixture.snap_sk]).expect("s");
    let expired_ts = build_timestamp_metadata(1, PAST_UNIX, 1, &expired_snap_bytes);
    let expired_ts_bytes = sign_metadata(expired_ts, &[&fixture.ts_sk]).expect("ts");
    let expired_raw = ads_plugin::tuf::TufMetadataRaw {
        root: fixture.root_bytes.clone(),
        timestamp: expired_ts_bytes,
        snapshot: expired_snap_bytes,
        targets: expired_targets_bytes,
    };
    let mut expired_client = TufClient::from_cached_raw(expired_raw).expect("load expired cache");
    let fresh_targets = build_targets_metadata(2, FUTURE_UNIX, BTreeMap::new());
    let fresh_targets_bytes = sign_metadata(fresh_targets, &[&fixture.targets_sk]).expect("t2");
    let fresh_snap = build_snapshot_metadata(2, FUTURE_UNIX, 2, &fresh_targets_bytes);
    let fresh_snap_bytes = sign_metadata(fresh_snap, &[&fixture.snap_sk]).expect("s2");
    let fresh_ts = build_timestamp_metadata(2, FUTURE_UNIX, 2, &fresh_snap_bytes);
    let fresh_ts_bytes = sign_metadata(fresh_ts, &[&fixture.ts_sk]).expect("ts2");
    let mut t_v2 = MapTransport::new();
    t_v2.insert("metadata/timestamp.json", fresh_ts_bytes);
    t_v2.insert("metadata/2.snapshot.json", fresh_snap_bytes);
    t_v2.insert("metadata/2.targets.json", fresh_targets_bytes);
    let refreshed = expired_client
        .refresh(&t_v2, NOW_UNIX)
        .expect("refresh after expired cache");
    assert_eq!(refreshed.targets.version, 2);
}

// =========================================================================
// 14. HashingWriter enforces max_bytes even if transport ignores it (F2)
// =========================================================================

struct UnboundedTargetTransport {
    payload: Vec<u8>,
}

impl TufTransport for UnboundedTargetTransport {
    fn fetch_metadata(&self, relative_path: &str, _max_bytes: usize) -> Result<Vec<u8>, TufError> {
        Err(TufError::NotFound(relative_path.to_owned()))
    }

    fn fetch_target_to_writer(
        &self,
        _relative_path: &str,
        _max_bytes: u64,
        writer: &mut dyn Write,
    ) -> Result<u64, TufError> {
        // Deliberately ignore _max_bytes and try to write more than expected.
        writer.write_all(&self.payload)?;
        Ok(self.payload.len() as u64)
    }
}

#[test]
fn hashing_writer_rejects_oversized_target_from_unbounded_transport() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();
    let t = fixture.to_map_transport();

    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    client.refresh(&t, NOW_UNIX).expect("refresh");

    let mut oversized = fixture.bundle_bytes.clone();
    oversized.extend_from_slice(&[0xAA; 1024]);
    let bad_transport = UnboundedTargetTransport { payload: oversized };

    let tmp = tempfile::TempDir::new().expect("tmp");
    let modules_dir = tmp.path().join("modules");
    let staging_dir = tmp.path().join("staging");
    let err = client
        .fetch_and_install_target(
            &fixture.target_name,
            &bad_transport,
            &modules_dir,
            &staging_dir,
            &trust,
            &BundleStreamLimits::default(),
            NOW_UNIX,
        )
        .expect_err("oversized stream must fail");
    assert!(matches!(err, TufError::SizeLimitExceeded { .. }));
    assert!(!modules_dir.exists());
    assert_eq!(
        std::fs::read_dir(&staging_dir)
            .expect("read staging")
            .count(),
        0
    );
}

// =========================================================================
// 15. Same-version equivocation rejected for timestamp/snapshot meta (F4)
// =========================================================================

#[test]
fn same_version_equivocation_rejected_in_timestamp_and_snapshot() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();
    let t = fixture.to_map_transport();

    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    client.refresh(&t, NOW_UNIX).expect("initial refresh");

    // 15a. Timestamp v2 claims snapshot.json is still v1, but with a different hash
    let mut ts_equiv = build_timestamp_metadata(2, FUTURE_UNIX, 1, b"different-snapshot-bytes");
    ts_equiv.meta.get_mut("snapshot.json").expect("snap").length = fixture.snap_bytes.len() as u64;
    let ts_equiv_bytes = sign_metadata(ts_equiv, &[&fixture.ts_sk]).expect("ts");
    let mut t_ts_equiv = fixture.to_map_transport();
    t_ts_equiv.insert("metadata/timestamp.json", ts_equiv_bytes);
    assert!(matches!(
        client.refresh(&t_ts_equiv, NOW_UNIX),
        Err(TufError::HashMismatch { .. })
    ));

    // 15b. Snapshot v2 claims targets.json is still v1, but with a different length/hash
    let snap_equiv = build_snapshot_metadata(2, FUTURE_UNIX, 1, b"different-targets-bytes");
    let snap_equiv_bytes = sign_metadata(snap_equiv, &[&fixture.snap_sk]).expect("snap");
    let ts_v2 = build_timestamp_metadata(2, FUTURE_UNIX, 2, &snap_equiv_bytes);
    let ts_v2_bytes = sign_metadata(ts_v2, &[&fixture.ts_sk]).expect("ts2");
    let mut t_snap_equiv = fixture.to_map_transport();
    t_snap_equiv.insert("metadata/timestamp.json", ts_v2_bytes);
    t_snap_equiv.insert("metadata/2.snapshot.json", snap_equiv_bytes);
    assert!(matches!(
        client.refresh(&t_snap_equiv, NOW_UNIX),
        Err(TufError::LengthMismatch { .. })
    ));
}

// =========================================================================
// 16. Raw signed Value extra fields, pubkey dedup across keyids,
//     consistent_snapshot=false install, FileTufTransport targets,
//     MAX_SNAPSHOT_BYTES/MAX_TARGETS_BYTES via refresh, write_static_repo
//     name validation, and raw key object extra fields (F5, F8, F9)
// =========================================================================

#[test]
fn signature_verified_over_raw_signed_value_with_extra_field() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();
    let mut t = fixture.to_map_transport();

    // Build a targets.json v2 with an unknown extra field inside `signed`,
    // and sign its canonical JSON bytes directly.
    let mut targets_val: Value = serde_json::from_slice(&fixture.targets_bytes).expect("json");
    targets_val["signed"]["version"] = json!(2);
    targets_val["signed"]["x-extra-vendor-field"] = json!({"flag": true, "count": 42});
    let canonical = canonical_json_bytes(&targets_val["signed"]).expect("canonical");
    let keyid = compute_keyid(&key_spec_from_signing_key(&fixture.targets_sk)).expect("kid");
    let sig = hex::encode(fixture.targets_sk.sign(&canonical).to_bytes());
    targets_val["signatures"] = json!([{ "keyid": keyid, "sig": sig }]);
    let valid_extra_targets_bytes = serde_json::to_vec(&targets_val).expect("vec");

    let snap2 = build_snapshot_metadata(2, FUTURE_UNIX, 2, &valid_extra_targets_bytes);
    let snap2_bytes = sign_metadata(snap2, &[&fixture.snap_sk]).expect("snap2");
    let ts2 = build_timestamp_metadata(2, FUTURE_UNIX, 2, &snap2_bytes);
    let ts2_bytes = sign_metadata(ts2, &[&fixture.ts_sk]).expect("ts2");

    t.insert("metadata/timestamp.json", ts2_bytes);
    t.insert("metadata/2.snapshot.json", snap2_bytes);
    t.insert("metadata/2.targets.json", valid_extra_targets_bytes);

    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    let bundle = client
        .refresh(&t, NOW_UNIX)
        .expect("validly signed extra field must be accepted");
    assert_eq!(bundle.targets.version, 2);

    // Tamper with ONLY the unknown extra field without re-signing -> must fail signature check
    targets_val["signed"]["x-extra-vendor-field"]["count"] = json!(99);
    let tampered_targets_bytes = serde_json::to_vec(&targets_val).expect("vec");
    let snap3 = build_snapshot_metadata(3, FUTURE_UNIX, 2, &tampered_targets_bytes);
    let snap3_bytes = sign_metadata(snap3, &[&fixture.snap_sk]).expect("snap3");
    let ts3 = build_timestamp_metadata(3, FUTURE_UNIX, 3, &snap3_bytes);
    let ts3_bytes = sign_metadata(ts3, &[&fixture.ts_sk]).expect("ts3");
    t.insert("metadata/timestamp.json", ts3_bytes);
    t.insert("metadata/3.snapshot.json", snap3_bytes);
    t.insert("metadata/2.targets.json", tampered_targets_bytes);

    let mut fresh_client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap fresh");
    assert!(matches!(
        fresh_client.refresh(&t, NOW_UNIX),
        Err(TufError::InsufficientSignatures { .. })
    ));
}

#[test]
fn duplicate_pubkey_under_different_keyids_counts_once() {
    let root_sk = key(101);
    let pk_lower = hex::encode(root_sk.verifying_key().to_bytes());
    let pk_upper = pk_lower.to_ascii_uppercase();

    let key_lower_val = json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": { "public": pk_lower }
    });
    let key_upper_val = json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": { "public": pk_upper }
    });
    let kid_lower = hex::encode(Sha256::digest(
        canonical_json_bytes(&key_lower_val).expect("c1"),
    ));
    let kid_upper = hex::encode(Sha256::digest(
        canonical_json_bytes(&key_upper_val).expect("c2"),
    ));
    assert_ne!(kid_lower, kid_upper);

    let signed = json!({
        "_type": "root",
        "spec_version": "1.0.31",
        "version": 1,
        "expires": format_rfc3339_utc(FUTURE_UNIX),
        "consistent_snapshot": true,
        "keys": {
            &kid_lower: key_lower_val,
            &kid_upper: key_upper_val,
        },
        "roles": {
            "root": { "keyids": [&kid_lower, &kid_upper], "threshold": 2 },
            "timestamp": { "keyids": [&kid_lower], "threshold": 1 },
            "snapshot": { "keyids": [&kid_lower], "threshold": 1 },
            "targets": { "keyids": [&kid_lower], "threshold": 1 },
        }
    });
    let canonical = canonical_json_bytes(&signed).expect("canonical");
    let sig = hex::encode(root_sk.sign(&canonical).to_bytes());
    let root_bytes = serde_json::to_vec(&json!({
        "signatures": [
            { "keyid": kid_lower, "sig": sig },
            { "keyid": kid_upper, "sig": sig },
        ],
        "signed": signed,
    }))
    .expect("root vec");

    let err = verify_bootstrap_root(&root_bytes, &RegistryTrustStore::empty(), None, true)
        .expect_err("same pubkey under two keyids must count only once");
    assert!(matches!(
        err,
        TufError::InsufficientSignatures {
            valid: 1,
            threshold: 2,
            ..
        }
    ));
}

#[test]
fn fetch_and_install_consistent_snapshot_false_and_file_transport_target_checks() {
    let fixture = TestRepoFixture::build(false);
    let mut full_trust = fixture.trust_store();
    full_trust
        .add_official_pubkey(&fixture.bundle_sk.verifying_key().to_bytes())
        .expect("add bundle signer");

    let repo_dir = tempfile::TempDir::new().expect("repo");
    write_static_repo(
        repo_dir.path(),
        false,
        &[(1, fixture.root_bytes.as_slice())],
        &fixture.ts_bytes,
        1,
        &fixture.snap_bytes,
        1,
        &fixture.targets_bytes,
        &[(
            fixture.target_name.as_str(),
            fixture.bundle_bytes.as_slice(),
        )],
    )
    .expect("write static repo");

    // Verify FileTufTransport::fetch_target_to_writer traversal, symlink, and oversize guards
    let transport = FileTufTransport::new(repo_dir.path());
    let mut sink = Vec::new();
    assert!(matches!(
        transport.fetch_target_to_writer("../escape.adsbundle", 1024, &mut sink),
        Err(TufError::Transport(_))
    ));
    assert!(matches!(
        transport.fetch_target_to_writer(&format!("targets/{}", fixture.target_name), 1, &mut sink),
        Err(TufError::SizeLimitExceeded { .. })
    ));

    #[cfg(unix)]
    {
        let link_path = repo_dir.path().join("targets/link.adsbundle");
        std::os::unix::fs::symlink(
            repo_dir.path().join("targets").join(&fixture.target_name),
            &link_path,
        )
        .expect("symlink");
        assert!(matches!(
            transport.fetch_target_to_writer("targets/link.adsbundle", 1024 * 1024, &mut sink),
            Err(TufError::Transport(_))
        ));
    }

    // End-to-end refresh + fetch_and_install_target with consistent_snapshot = false
    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &full_trust, None, false)
            .expect("bootstrap");
    client.refresh(&transport, NOW_UNIX).expect("refresh");

    let out_dir = tempfile::TempDir::new().expect("out");
    let modules_dir = out_dir.path().join("modules");
    let staging_dir = out_dir.path().join("staging");
    let installed = client
        .fetch_and_install_target(
            &fixture.target_name,
            &transport,
            &modules_dir,
            &staging_dir,
            &full_trust,
            &BundleStreamLimits::default(),
            NOW_UNIX,
        )
        .expect("install consistent_snapshot=false");
    assert_eq!(installed.index.modules.len(), 1);
    assert_eq!(installed.index.modules[0].id, "my-validator");
}

#[test]
fn refresh_rejects_oversized_snapshot_and_targets_metadata() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();

    // 1. Timestamp declares snapshot.json length > MAX_SNAPSHOT_BYTES
    let mut ts_big_snap = build_timestamp_metadata(1, FUTURE_UNIX, 1, &fixture.snap_bytes);
    ts_big_snap
        .meta
        .get_mut("snapshot.json")
        .expect("snap")
        .length = (MAX_SNAPSHOT_BYTES as u64) + 1;
    let ts_big_snap_bytes = sign_metadata(ts_big_snap, &[&fixture.ts_sk]).expect("ts");
    let mut transport_big_snap = fixture.to_map_transport();
    transport_big_snap.insert("metadata/timestamp.json", ts_big_snap_bytes);

    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    assert!(matches!(
        client.refresh(&transport_big_snap, NOW_UNIX),
        Err(TufError::SizeLimitExceeded { .. })
    ));

    // 2. Snapshot declares targets.json length > MAX_TARGETS_BYTES
    let mut snap_big_targets = build_snapshot_metadata(1, FUTURE_UNIX, 1, &fixture.targets_bytes);
    snap_big_targets
        .meta
        .get_mut("targets.json")
        .expect("targets")
        .length = (MAX_TARGETS_BYTES as u64) + 1;
    let snap_big_targets_bytes =
        sign_metadata(snap_big_targets, &[&fixture.snap_sk]).expect("snap");
    let ts_for_big_targets = build_timestamp_metadata(1, FUTURE_UNIX, 1, &snap_big_targets_bytes);
    let ts_for_big_targets_bytes =
        sign_metadata(ts_for_big_targets, &[&fixture.ts_sk]).expect("ts");
    let mut transport_big_targets = fixture.to_map_transport();
    transport_big_targets.insert("metadata/timestamp.json", ts_for_big_targets_bytes);
    transport_big_targets.insert("metadata/1.snapshot.json", snap_big_targets_bytes);

    assert!(matches!(
        client.refresh(&transport_big_targets, NOW_UNIX),
        Err(TufError::SizeLimitExceeded { .. })
    ));
}

#[test]
fn write_static_repo_rejects_unsafe_target_names() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    for bad in ["../evil.adsbundle", "sub/evil.adsbundle", "evil.tar"] {
        assert!(matches!(
            write_static_repo(
                tmp.path(),
                false,
                &[],
                b"{}",
                1,
                b"{}",
                1,
                b"{}",
                &[(bad, b"x")]
            ),
            Err(TufError::UnsafeTargetName(_))
        ));
    }
}

#[test]
fn root_keyid_computed_over_raw_key_json_with_extra_fields() {
    let root_sk = key(112);
    let raw_key = json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyid_hash_algorithms": ["sha256", "sha512"],
        "keyval": {
            "public": hex::encode(root_sk.verifying_key().to_bytes()),
        }
    });
    let keyid = hex::encode(Sha256::digest(
        canonical_json_bytes(&raw_key).expect("canonical key"),
    ));
    let signed = json!({
        "_type": "root",
        "spec_version": "1.0.31",
        "version": 1,
        "expires": format_rfc3339_utc(FUTURE_UNIX),
        "consistent_snapshot": true,
        "keys": { &keyid: raw_key },
        "roles": {
            "root": { "keyids": [&keyid], "threshold": 1 },
            "timestamp": { "keyids": [&keyid], "threshold": 1 },
            "snapshot": { "keyids": [&keyid], "threshold": 1 },
            "targets": { "keyids": [&keyid], "threshold": 1 },
        }
    });
    let canonical = canonical_json_bytes(&signed).expect("canonical signed");
    let sig = hex::encode(root_sk.sign(&canonical).to_bytes());
    let root_bytes = serde_json::to_vec(&json!({
        "signatures": [{ "keyid": keyid, "sig": sig }],
        "signed": signed,
    }))
    .expect("root vec");

    let root = verify_bootstrap_root(&root_bytes, &RegistryTrustStore::empty(), None, true)
        .expect("root with extra keyid_hash_algorithms field must verify");
    assert_eq!(root.version, 1);
}

// =========================================================================
// 17. Gate 3 regressions: F8 (freeze check in fetch_and_install_target),
//     F2/F9 (full TufModuleDescriptor match), F3 (same-version equivocation
//     for timestamp & targets), F5 (pre-transport target length vs limits)
// =========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn fetch_and_install_target_rejects_expired_cached_roles_without_transport_call() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();

    let custom = TargetBundleCustom {
        modules: vec![TufModuleDescriptor {
            id: String::from("my-validator"),
            version: Version::new(1, 0, 0),
            kind: PluginKind::Validator,
            abi: PluginAbi::NativeCAbi,
            target_triple: String::from("x86_64-unknown-linux-gnu"),
            requires_core: VersionReq::parse(">=1.0.0").expect("req"),
        }],
    };

    for expired_role in ["root", "timestamp", "snapshot", "targets"] {
        let root_exp = if expired_role == "root" {
            PAST_UNIX
        } else {
            FUTURE_UNIX
        };
        let ts_exp = if expired_role == "timestamp" {
            PAST_UNIX
        } else {
            FUTURE_UNIX
        };
        let snap_exp = if expired_role == "snapshot" {
            PAST_UNIX
        } else {
            FUTURE_UNIX
        };
        let targets_exp = if expired_role == "targets" {
            PAST_UNIX
        } else {
            FUTURE_UNIX
        };

        let mut targets_map = BTreeMap::new();
        targets_map.insert(
            fixture.target_name.clone(),
            target_file_meta_from_bytes(&fixture.bundle_bytes, Some(custom.clone())),
        );
        let targets = build_targets_metadata(1, targets_exp, targets_map);
        let targets_bytes = sign_metadata(targets, &[&fixture.targets_sk]).expect("sign targets");

        let snap = build_snapshot_metadata(1, snap_exp, 1, &targets_bytes);
        let snap_bytes = sign_metadata(snap, &[&fixture.snap_sk]).expect("sign snap");

        let ts = build_timestamp_metadata(1, ts_exp, 1, &snap_bytes);
        let ts_bytes = sign_metadata(ts, &[&fixture.ts_sk]).expect("sign ts");

        let root = build_root_metadata(
            1,
            root_exp,
            true,
            RoleKeys {
                keys: &[&fixture.root_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&fixture.ts_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&fixture.snap_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[&fixture.targets_sk],
                threshold: 1,
            },
        )
        .expect("build root");
        let root_bytes = sign_metadata(root, &[&fixture.root_sk]).expect("sign root");

        let client = TufClient::from_cached_raw(ads_plugin::tuf::TufMetadataRaw {
            root: root_bytes,
            timestamp: ts_bytes,
            snapshot: snap_bytes,
            targets: targets_bytes,
        })
        .expect("from_cached_raw allows expired cache for refresh");

        let transport = fixture.to_map_transport();
        let tmp = tempfile::TempDir::new().expect("tmp");
        let err = client
            .fetch_and_install_target(
                &fixture.target_name,
                &transport,
                &tmp.path().join("modules"),
                &tmp.path().join("staging"),
                &trust,
                &BundleStreamLimits::default(),
                NOW_UNIX,
            )
            .expect_err("expired cached role must be rejected");
        assert!(
            matches!(err, TufError::MetadataExpired { ref role, .. } if role == expired_role),
            "expected MetadataExpired for '{expired_role}', got {err:?}"
        );
        assert_eq!(
            transport.call_count(),
            0,
            "transport must NOT be called when cached '{expired_role}' is expired"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn verify_custom_matches_index_rejects_kind_abi_and_requires_core_mismatch() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();

    let mismatch_cases: [(&str, TufModuleDescriptor); 3] = [
        (
            "kind",
            TufModuleDescriptor {
                id: String::from("my-validator"),
                version: Version::new(1, 0, 0),
                kind: PluginKind::Analyzer,
                abi: PluginAbi::NativeCAbi,
                target_triple: String::from("x86_64-unknown-linux-gnu"),
                requires_core: VersionReq::parse(">=1.0.0").expect("req"),
            },
        ),
        (
            "abi",
            TufModuleDescriptor {
                id: String::from("my-validator"),
                version: Version::new(1, 0, 0),
                kind: PluginKind::Validator,
                abi: PluginAbi::WasmWit,
                target_triple: String::from("x86_64-unknown-linux-gnu"),
                requires_core: VersionReq::parse(">=1.0.0").expect("req"),
            },
        ),
        (
            "requires_core",
            TufModuleDescriptor {
                id: String::from("my-validator"),
                version: Version::new(1, 0, 0),
                kind: PluginKind::Validator,
                abi: PluginAbi::NativeCAbi,
                target_triple: String::from("x86_64-unknown-linux-gnu"),
                requires_core: VersionReq::parse(">=2.0.0").expect("req"),
            },
        ),
    ];

    let sha = hex::encode(Sha256::digest(&fixture.bundle_bytes));
    for (field_name, bad_desc) in mismatch_cases {
        let mut targets_map = BTreeMap::new();
        targets_map.insert(
            fixture.target_name.clone(),
            target_file_meta_from_bytes(
                &fixture.bundle_bytes,
                Some(TargetBundleCustom {
                    modules: vec![bad_desc],
                }),
            ),
        );
        let targets = build_targets_metadata(1, FUTURE_UNIX, targets_map);
        let targets_bytes = sign_metadata(targets, &[&fixture.targets_sk]).expect("t1");
        let snap = build_snapshot_metadata(1, FUTURE_UNIX, 1, &targets_bytes);
        let snap_bytes = sign_metadata(snap, &[&fixture.snap_sk]).expect("s1");
        let ts = build_timestamp_metadata(1, FUTURE_UNIX, 1, &snap_bytes);
        let ts_bytes = sign_metadata(ts, &[&fixture.ts_sk]).expect("ts1");

        let mut transport = MapTransport::new();
        transport.insert("metadata/timestamp.json", ts_bytes);
        transport.insert("metadata/1.snapshot.json", snap_bytes);
        transport.insert("metadata/1.targets.json", targets_bytes);
        transport.insert(
            format!("targets/{sha}.{}", fixture.target_name),
            fixture.bundle_bytes.clone(),
        );

        let mut client =
            TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
                .expect("bootstrap");
        client.refresh(&transport, NOW_UNIX).expect("refresh");

        let tmp = tempfile::TempDir::new().expect("tmp");
        let modules_dir = tmp.path().join("modules");
        let staging_dir = tmp.path().join("staging");
        let err = client
            .fetch_and_install_target(
                &fixture.target_name,
                &transport,
                &modules_dir,
                &staging_dir,
                &trust,
                &BundleStreamLimits::default(),
                NOW_UNIX,
            )
            .expect_err("custom descriptor mismatch must fail");
        assert!(
            matches!(err, TufError::BundleMetadataMismatch(_)),
            "expected BundleMetadataMismatch for mismatched '{field_name}', got {err:?}"
        );
        assert!(
            !modules_dir.exists(),
            "modules_dir must remain untouched on '{field_name}' mismatch"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn same_version_equivocation_rejected_for_timestamp_and_targets() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();
    let t = fixture.to_map_transport();

    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    client.refresh(&t, NOW_UNIX).expect("initial refresh v1");

    // 1. Timestamp same-version equivocation: v1 with different expires
    let ts_v1_equiv = build_timestamp_metadata(1, FUTURE_UNIX + 60, 1, &fixture.snap_bytes);
    let ts_v1_equiv_bytes = sign_metadata(ts_v1_equiv, &[&fixture.ts_sk]).expect("ts1 equiv");
    let mut t_ts_equiv = fixture.to_map_transport();
    t_ts_equiv.insert("metadata/timestamp.json", ts_v1_equiv_bytes);
    assert!(
        client.refresh(&t_ts_equiv, NOW_UNIX).is_err(),
        "same-version timestamp equivocation must be rejected"
    );

    // 2. Targets same-version equivocation after timestamp/snapshot key rotation:
    //    root v2 rotates timestamp & snapshot keys (resetting cached ts/snap),
    //    while targets stays at v1 with modified content.
    let new_ts_sk = key(120);
    let new_snap_sk = key(121);
    let root2 = build_root_metadata(
        2,
        FUTURE_UNIX,
        true,
        RoleKeys {
            keys: &[&fixture.root_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&new_ts_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&new_snap_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&fixture.targets_sk],
            threshold: 1,
        },
    )
    .expect("root2");
    let root2_bytes = sign_metadata(root2, &[&fixture.root_sk]).expect("sign root2");

    // Different targets.json still claiming version 1 (empty targets map instead of 1 target)
    let targets_v1_equiv = build_targets_metadata(1, FUTURE_UNIX, BTreeMap::new());
    let targets_v1_equiv_bytes =
        sign_metadata(targets_v1_equiv, &[&fixture.targets_sk]).expect("t1 equiv");
    let snap_v1_new = build_snapshot_metadata(1, FUTURE_UNIX, 1, &targets_v1_equiv_bytes);
    let snap_v1_new_bytes = sign_metadata(snap_v1_new, &[&new_snap_sk]).expect("s1 new");
    let ts_v1_new = build_timestamp_metadata(1, FUTURE_UNIX, 1, &snap_v1_new_bytes);
    let ts_v1_new_bytes = sign_metadata(ts_v1_new, &[&new_ts_sk]).expect("ts1 new");

    let mut t_targets_equiv = MapTransport::new();
    t_targets_equiv.insert("metadata/2.root.json", root2_bytes);
    t_targets_equiv.insert("metadata/timestamp.json", ts_v1_new_bytes);
    t_targets_equiv.insert("metadata/1.snapshot.json", snap_v1_new_bytes);
    t_targets_equiv.insert("metadata/1.targets.json", targets_v1_equiv_bytes);

    assert!(
        client.refresh(&t_targets_equiv, NOW_UNIX).is_err(),
        "same-version targets equivocation after ts/snap key rotation must be rejected"
    );
    // State must remain unchanged at root v1
    assert_eq!(client.root().version, 1);
    assert_eq!(client.targets().expect("targets").targets.len(), 1);
}

#[test]
fn fetch_and_install_target_rejects_oversized_target_meta_before_transport_call() {
    let fixture = TestRepoFixture::build(true);
    let trust = fixture.trust_store();
    let t = fixture.to_map_transport();

    let mut client =
        TufClient::from_bootstrap_root(fixture.root_bytes.clone(), &trust, None, false)
            .expect("bootstrap");
    client.refresh(&t, NOW_UNIX).expect("refresh");

    let calls_before = t.call_count();
    let tight_limits = BundleStreamLimits {
        max_index_bytes: 64,
        max_artifact_bytes: 64,
        max_total_bytes: 64,
        max_entries: 1,
    };
    let tmp = tempfile::TempDir::new().expect("tmp");
    let modules_dir = tmp.path().join("modules");
    let staging_dir = tmp.path().join("staging");
    let err = client
        .fetch_and_install_target(
            &fixture.target_name,
            &t,
            &modules_dir,
            &staging_dir,
            &trust,
            &tight_limits,
            NOW_UNIX,
        )
        .expect_err("target_meta.length exceeding BundleStreamLimits must fail pre-transport");
    assert!(
        matches!(err, TufError::SizeLimitExceeded { .. }),
        "expected SizeLimitExceeded, got {err:?}"
    );
    assert_eq!(
        t.call_count(),
        calls_before,
        "transport must NOT be called when target_meta.length exceeds BundleStreamLimits"
    );
    assert!(!modules_dir.exists());
    assert!(!staging_dir.exists());
}
