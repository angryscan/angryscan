use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use ads_flow::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, FsDataSource, FsDiscoveryConfig,
    FsFileReader, OpenedObject, RandomAccessSource, normalize_windows_long_path,
};
use ads_sink::{ErrorKind, SkipReason};
use tempfile::TempDir;

type DiscoveryReport = (
    Vec<DiscoveredObject>,
    Vec<(u64, SkipReason)>,
    Vec<(String, ErrorKind)>,
);

fn collect_discovery(source: &FsDataSource) -> Result<DiscoveryReport, DataSourceError> {
    let mut objects = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();
    let cancel = || false;
    source.discover(&cancel, &mut |ev| {
        match ev {
            DiscoveryEvent::Object(obj) => objects.push(obj),
            DiscoveryEvent::SkippedPreScan { bytes, reason } => skipped.push((bytes, reason)),
            DiscoveryEvent::Error {
                uri, error_kind, ..
            } => errors.push((uri, error_kind)),
        }
        true
    })?;
    Ok((objects, skipped, errors))
}

#[test]
fn fs_discovery_filters_globs_and_size_bounds() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    fs::create_dir_all(root.join(".git/objects")).unwrap();
    fs::write(root.join(".git/config"), vec![b'a'; 50]).unwrap();
    fs::write(root.join(".git/objects/pack"), vec![b'b'; 200]).unwrap();

    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), vec![b'c'; 120]).unwrap();
    fs::write(root.join("src/tiny.rs"), vec![b'd'; 5]).unwrap();
    fs::write(root.join("src/huge.rs"), vec![b'e'; 500]).unwrap();
    fs::write(root.join("notes.txt"), vec![b'f'; 100]).unwrap();

    let cfg = FsDiscoveryConfig::new(vec![root.to_path_buf()])
        .with_include_globs(["*.rs"])
        .with_exclude_globs([".git/"])
        .with_min_file_size(Some(20))
        .with_max_file_size(Some(300));

    let source = FsDataSource::new(cfg).expect("valid config");
    assert_eq!(source.source_id(), "fs");

    let (objects, skipped, errors) = collect_discovery(&source).expect("discover");
    assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    assert_eq!(
        objects.len(),
        1,
        "expected only src/lib.rs, got {objects:?}"
    );
    assert_eq!(objects[0].file_name.as_deref(), Some("lib.rs"));
    assert_eq!(objects[0].extension.as_deref(), Some("rs"));
    assert_eq!(objects[0].total_bytes, 120);
    assert!(objects[0].source_fingerprint.is_some());

    // `.git/` directory skipped as 1 entry (without descending into its 2 files)
    // + `tiny.rs` (5 bytes) + `huge.rs` (500 bytes) + `notes.txt` (100 bytes) = 4
    assert_eq!(
        skipped.len(),
        4,
        "expected 4 skipped entries, got {skipped:?}"
    );
    assert!(
        skipped
            .iter()
            .all(|(_, reason)| *reason == SkipReason::PreScanFiltered)
    );

    // Also verify `.git/**` and `.git` patterns prune `.git` subtree without descending.
    for pattern in [".git/**", ".git"] {
        let cfg = FsDiscoveryConfig::new(vec![root.to_path_buf()])
            .with_include_globs(["*.rs"])
            .with_exclude_globs([pattern])
            .with_min_file_size(Some(20))
            .with_max_file_size(Some(300));
        let source = FsDataSource::new(cfg).unwrap();
        let (objs, sk, errs) = collect_discovery(&source).unwrap();
        assert_eq!(errs, []);
        assert_eq!(objs.len(), 1, "pattern={pattern}");
        assert_eq!(sk.len(), 4, "pattern={pattern} sk={sk:?}");
    }

    // F1 regression: relative globs must NOT match ancestor directories above `root` (e.g. `/tmp/...`).
    let ancestor_name = root
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| String::from("tmp"));
    let ancestor_star = format!("*{ancestor_name}*");
    let ancestor_globstar = format!("**/{ancestor_name}/**");
    let cfg_ancestor_exclude = FsDiscoveryConfig::new(vec![root.to_path_buf()])
        .with_include_globs(["*.rs"])
        .with_exclude_globs([ancestor_star.as_str(), ancestor_globstar.as_str()])
        .with_min_file_size(Some(20))
        .with_max_file_size(Some(300));
    let source_ancestor = FsDataSource::new(cfg_ancestor_exclude).unwrap();
    let (objs, _, errs) = collect_discovery(&source_ancestor).unwrap();
    assert_eq!(errs, []);
    assert_eq!(
        objs.len(),
        1,
        "relative exclude globs matched ancestor above root: {objs:?}"
    );
}

#[cfg(unix)]
#[test]
fn fs_discovery_skips_unix_fifo_before_open() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    let regular = root.join("regular.txt");
    fs::write(&regular, b"hello world").unwrap();

    let fifo = root.join("pipe.fifo");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    let fifo_link = root.join("link_to_fifo");
    symlink(&fifo, &fifo_link).unwrap();

    for follow in [false, true] {
        let cfg = FsDiscoveryConfig::new(vec![root.to_path_buf()]).with_follow_symlinks(follow);
        let source = FsDataSource::new(cfg).unwrap();
        let (objects, skipped, errors) = collect_discovery(&source).expect("discover without hang");
        assert!(errors.is_empty(), "follow={follow}: {errors:?}");
        assert_eq!(objects.len(), 1, "follow={follow}: {objects:?}");
        assert_eq!(objects[0].file_name.as_deref(), Some("regular.txt"));
        assert!(
            skipped.len() >= 2,
            "expected FIFO and symlink to be skipped pre-scan (follow={follow}): {skipped:?}"
        );
    }

    // Even if a forged DiscoveredObject points to a FIFO (TOCTOU), open() refuses before File::open().
    let forged_fifo = DiscoveredObject {
        uri: format!("file://{}", fifo.display()),
        source_id: String::from("fs"),
        file_name: Some(String::from("pipe.fifo")),
        extension: Some(String::from("fifo")),
        mime_hint: None,
        total_bytes: 0,
        source_fingerprint: None,
        opaque_key: fifo.to_string_lossy().into_owned(),
    };
    let cfg = FsDiscoveryConfig::new(vec![root.to_path_buf()]);
    let source = FsDataSource::new(cfg).unwrap();
    let err = source
        .open(&forged_fifo)
        .expect_err("open on FIFO must fail");
    assert_eq!(err.to_error_kind(), Some(ErrorKind::Io));

    // F4 regression: direct FsFileReader::open() on FIFO must fail pre-open without hanging.
    let reader_err = FsFileReader::open(&fifo).expect_err("FsFileReader::open on FIFO must fail");
    assert_eq!(reader_err.to_error_kind(), Some(ErrorKind::Io));

    // F2 regression: returning `false` from `emit` on a SkippedPreScan (FIFO) stops discovery immediately.
    let mut events_after_stop = Vec::new();
    source
        .discover(&|| false, &mut |ev| {
            events_after_stop.push(ev);
            !matches!(
                events_after_stop.last(),
                Some(DiscoveryEvent::SkippedPreScan { .. })
            )
        })
        .unwrap();
    assert!(
        matches!(
            events_after_stop.last(),
            Some(DiscoveryEvent::SkippedPreScan { .. })
        ),
        "expected discovery to stop immediately on false from SkippedPreScan: {events_after_stop:?}"
    );
    assert!(
        !events_after_stop
            .iter()
            .any(|ev| matches!(ev, DiscoveryEvent::Object(o) if o.file_name.as_deref() == Some("regular.txt"))),
        "discovery continued after emit returned false on SkippedPreScan: {events_after_stop:?}"
    );
}

#[cfg(unix)]
#[test]
fn fs_discovery_symlink_loop_handling() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    fs::create_dir_all(root.join("dir/sub")).unwrap();
    fs::write(root.join("dir/a.txt"), b"alpha").unwrap();
    symlink(root, root.join("dir/sub/loop")).unwrap();

    // follow_symlinks = false: symlink is skipped
    let cfg_no_follow =
        FsDiscoveryConfig::new(vec![root.to_path_buf()]).with_follow_symlinks(false);
    let src_no_follow = FsDataSource::new(cfg_no_follow).unwrap();
    let (objs_no_follow, skipped, errors) = collect_discovery(&src_no_follow).unwrap();
    assert_eq!(errors, []);
    assert_eq!(objs_no_follow.len(), 1);
    assert_eq!(skipped.len(), 1);

    // follow_symlinks = true: cycle is detected and broken without infinite recursion
    let cfg_follow = FsDiscoveryConfig::new(vec![root.to_path_buf()]).with_follow_symlinks(true);
    let src_follow = FsDataSource::new(cfg_follow).unwrap();
    let (objs_follow, _skipped, errors) = collect_discovery(&src_follow).unwrap();
    assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    assert_eq!(objs_follow.len(), 1);
    assert_eq!(objs_follow[0].file_name.as_deref(), Some("a.txt"));
}

#[cfg(unix)]
#[test]
fn fs_discovery_permission_denied_emits_error_without_aborting_scan() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    fs::write(root.join("good.txt"), b"ok").unwrap();
    let locked_dir = root.join("locked_dir");
    fs::create_dir(&locked_dir).unwrap();
    fs::write(locked_dir.join("hidden.txt"), b"secret").unwrap();

    let unreadable_file = root.join("unreadable.txt");
    fs::write(&unreadable_file, b"cant read").unwrap();

    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o000)).unwrap();

    // Skip permission checks if process is running as root (CAP_DAC_OVERRIDE).
    let probe_open = fs::File::open(&unreadable_file);
    let is_privileged = probe_open.is_ok();
    drop(probe_open);

    if !is_privileged {
        let cfg = FsDiscoveryConfig::new(vec![root.to_path_buf()]);
        let source = FsDataSource::new(cfg).unwrap();
        let (objects, _skipped, errors) = collect_discovery(&source).unwrap();

        assert!(
            objects
                .iter()
                .any(|o| o.file_name.as_deref() == Some("good.txt")),
            "good.txt should still be discovered: {objects:?}"
        );
        assert!(
            errors
                .iter()
                .any(|(_, kind)| *kind == ErrorKind::PermissionDenied),
            "expected PermissionDenied discovery error, got {errors:?}"
        );

        let unreadable_obj = objects
            .iter()
            .find(|o| o.file_name.as_deref() == Some("unreadable.txt"))
            .expect("unreadable.txt discovered via directory stat");
        let open_err = source.open(unreadable_obj).unwrap_err();
        assert_eq!(open_err.to_error_kind(), Some(ErrorKind::PermissionDenied));
    }

    // Restore permissions so TempDir cleanup always succeeds cleanly.
    let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o644));
}

#[test]
fn windows_long_path_normalization_and_deep_tempdir() {
    // 1. Short drive path (< 248 chars) stays unchanged
    let short = Path::new(r"C:\short\file.txt");
    assert_eq!(
        normalize_windows_long_path(short),
        PathBuf::from(r"C:\short\file.txt")
    );

    // 2. Long drive path (>= 248 chars) gets `\\?\`
    let segment = "a".repeat(250);
    let long_drive = format!(r"C:\{segment}\file.txt");
    assert_eq!(
        normalize_windows_long_path(Path::new(&long_drive)),
        PathBuf::from(format!(r"\\?\C:\{segment}\file.txt"))
    );

    // 3. Long UNC path (>= 248 chars) gets `\\?\UNC\`
    let long_unc = format!(r"\\server\share\{segment}\file.txt");
    assert_eq!(
        normalize_windows_long_path(Path::new(&long_unc)),
        PathBuf::from(format!(r"\\?\UNC\server\share\{segment}\file.txt"))
    );

    // 4. Already prefixed `\\?\` path is idempotent
    let already = format!(r"\\?\C:\{segment}\file.txt");
    assert_eq!(
        normalize_windows_long_path(Path::new(&already)),
        PathBuf::from(&already)
    );

    // 4b. Supplementary-plane UTF-16 code units: 124 emoji = 248 UTF-16 code units (>= 248), chars() = 124
    let emoji_segment = "🦀".repeat(122);
    let win_emoji = format!(r"C:\{emoji_segment}\f"); // 5 ASCII + 244 UTF-16 = 249 UTF-16 units
    assert_eq!(
        normalize_windows_long_path(Path::new(&win_emoji)),
        PathBuf::from(format!(r"\\?\C:\{emoji_segment}\f"))
    );

    // 5. Deep real path (> 260 chars) in TempDir discovers, opens, and reads accurately
    let dir = TempDir::new().expect("tempdir");
    let mut deep = dir.path().to_path_buf();
    for i in 0..16 {
        deep.push(format!("nested_directory_level_{i:02}"));
    }
    fs::create_dir_all(&deep).unwrap();
    let deep_file = deep.join("payload_with_long_name.txt");
    assert!(deep_file.to_string_lossy().len() > 260);
    fs::write(&deep_file, b"deep-content-ok").unwrap();

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let (objects, _, errors) = collect_discovery(&source).unwrap();
    assert_eq!(errors, []);
    assert_eq!(objects.len(), 1);
    let OpenedObject::RandomAccess(reader) = source.open(&objects[0]).expect("open deep path")
    else {
        panic!("expected RandomAccess");
    };
    let mut buf = vec![0u8; usize::try_from(reader.len()).unwrap()];
    reader.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(buf, b"deep-content-ok");
}

#[test]
fn fs_file_reader_concurrent_read_at_four_threads() {
    let dir = TempDir::new().expect("tempdir");
    let file_path = dir.path().join("concurrent.bin");

    let total_len = 256 * 1024usize;
    let payload: Vec<u8> = (0..total_len)
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
        .collect();
    {
        let mut f = fs::File::create(&file_path).unwrap();
        f.write_all(&payload).unwrap();
        f.sync_all().unwrap();
    }

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![file_path])).unwrap();
    let (objects, _, _) = collect_discovery(&source).unwrap();
    assert_eq!(objects.len(), 1);

    let OpenedObject::RandomAccess(reader) = source.open(&objects[0]).unwrap() else {
        panic!("expected RandomAccess");
    };
    assert_eq!(reader.len(), u64::try_from(total_len).unwrap());

    let expected = Arc::new(payload);
    let mut handles = Vec::new();
    for tid in 0..4usize {
        let r = Arc::clone(&reader);
        let exp = Arc::clone(&expected);
        handles.push(thread::spawn(move || {
            let chunk = 4096usize;
            for step in 0..16usize {
                let offset = ((tid * 13 + step * 7) * 1024) % (total_len - chunk);
                let mut buf = vec![0u8; chunk];
                r.read_exact_at(u64::try_from(offset).unwrap(), &mut buf)
                    .expect("concurrent read_exact_at");
                assert_eq!(buf.as_slice(), &exp[offset..offset + chunk]);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
}

#[cfg(unix)]
#[test]
fn posix_backslash_filename_and_double_slash_path_are_not_corrupted() {
    let dir = TempDir::new().expect("tempdir");
    let backslash_file = dir.path().join(r"a\b.txt");
    let slash_dir = dir.path().join("a");
    fs::create_dir(&slash_dir).unwrap();
    let slash_file = slash_dir.join("b.txt");

    fs::write(&backslash_file, b"backslash").unwrap();
    fs::write(&slash_file, b"slash").unwrap();

    // Also create a >= 248 char path under `C:` directory on POSIX to ensure runtime never turns it into `\\?\C:\`.
    let long_rel_c = dir.path().join("C:");
    fs::create_dir(&long_rel_c).unwrap();
    let mut deep_c = long_rel_c.join("x".repeat(240));
    fs::create_dir(&deep_c).unwrap();
    deep_c.push("ok.txt");
    fs::write(&deep_c, b"c-colon-ok").unwrap();

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let (objects, _, errors) = collect_discovery(&source).unwrap();
    assert_eq!(errors, []);

    let bs_obj = objects
        .iter()
        .find(|o| o.file_name.as_deref() == Some(r"a\b.txt"))
        .expect("backslash file");
    let sl_obj = objects
        .iter()
        .find(|o| o.file_name.as_deref() == Some("b.txt"))
        .expect("slash file");
    assert_ne!(
        bs_obj.uri, sl_obj.uri,
        "POSIX filename with backslash collided with nested directory URI"
    );

    let OpenedObject::RandomAccess(r) = source.open(bs_obj).unwrap() else {
        panic!("expected RandomAccess");
    };
    let mut buf = vec![0u8; 9];
    r.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(buf, b"backslash");

    let reader = FsFileReader::open(&deep_c).expect("open POSIX path");
    assert_eq!(reader.len(), 10);

    // F3 check: `//...` >= 248 chars on POSIX stays untouched in FsFileReader::open (doesn't turn into `\\?\UNC\`).
    let double_slash = PathBuf::from(format!(
        "//{}",
        deep_c.to_string_lossy().trim_start_matches('/')
    ));
    let reader_ds = FsFileReader::open(&double_slash).expect("open double-slash POSIX path");
    assert_eq!(reader_ds.len(), 10);
}

#[test]
fn fs_discovery_cancellation_stops_early() {
    let dir = TempDir::new().expect("tempdir");
    for i in 0..5 {
        fs::write(dir.path().join(format!("f{i}.txt")), b"data").unwrap();
    }
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let cancelled = AtomicBool::new(false);
    let cancel = || cancelled.load(Ordering::Relaxed);
    let mut count = 0usize;
    let res = source.discover(&cancel, &mut |_ev| {
        count += 1;
        cancelled.store(true, Ordering::Relaxed);
        true
    });
    assert_eq!(res, Err(DataSourceError::Cancelled));
    assert_eq!(count, 1);
}

#[cfg(unix)]
#[test]
fn unix_non_utf8_filename_discovers_and_opens_losslessly() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = TempDir::new().expect("tempdir");
    let raw_name = OsStr::from_bytes(b"bad_\xff_\xfe_file.txt");
    let file_path = dir.path().join(raw_name);
    fs::write(&file_path, b"non-utf8-payload").unwrap();

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let (objects, _skipped, errors) = collect_discovery(&source).unwrap();
    assert_eq!(errors, []);
    assert_eq!(objects.len(), 1);
    assert!(
        objects[0].opaque_key.starts_with("\0unix-hex:"),
        "expected NUL-prefixed unix-hex opaque_key, got {:?}",
        objects[0].opaque_key
    );

    let OpenedObject::RandomAccess(reader) = source
        .open(&objects[0])
        .expect("FsDataSource::open must decode non-UTF-8 path losslessly")
    else {
        panic!("expected RandomAccess");
    };
    let mut buf = vec![0u8; usize::try_from(reader.len()).unwrap()];
    reader.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(buf, b"non-utf8-payload");
}

#[cfg(unix)]
#[test]
fn fs_discovery_one_file_system_skips_cross_device_file_symlink() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let root_dev = fs::metadata(root).unwrap().dev();

    // Find an existing regular file on a different filesystem device (e.g., `/proc/version` on procfs).
    let cross_dev_target = ["/proc/version", "/etc/hosts", "/bin/sh"]
        .into_iter()
        .map(Path::new)
        .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.dev() != root_dev));

    let Some(target) = cross_dev_target else {
        // Environment has all probed paths on a single device; cannot exercise cross-device boundary.
        return;
    };

    let local_file = root.join("local.txt");
    fs::write(&local_file, b"local").unwrap();
    let cross_link = root.join("cross_file_link.txt");
    symlink(target, &cross_link).unwrap();

    // With one_file_system = true and follow_symlinks = true, cross-device file symlink must be skipped.
    let cfg_one_fs = FsDiscoveryConfig::new(vec![root.to_path_buf()])
        .with_follow_symlinks(true)
        .with_one_file_system(true);
    let src_one_fs = FsDataSource::new(cfg_one_fs).unwrap();
    let (objs, skipped, errors) = collect_discovery(&src_one_fs).unwrap();
    assert_eq!(errors, []);
    assert_eq!(objs.len(), 1, "expected only local.txt, got {objs:?}");
    assert_eq!(objs[0].file_name.as_deref(), Some("local.txt"));
    assert!(
        !skipped.is_empty(),
        "expected cross-device file symlink to emit SkippedPreScan"
    );

    // With one_file_system = false and follow_symlinks = true, both files are discovered.
    let cfg_multi_fs = FsDiscoveryConfig::new(vec![root.to_path_buf()])
        .with_follow_symlinks(true)
        .with_one_file_system(false);
    let src_multi_fs = FsDataSource::new(cfg_multi_fs).unwrap();
    let (objs_multi, _, errors_multi) = collect_discovery(&src_multi_fs).unwrap();
    assert_eq!(errors_multi, []);
    assert_eq!(
        objs_multi.len(),
        2,
        "expected both files when one_file_system=false"
    );
}

#[cfg(unix)]
#[test]
fn unix_toctou_open_rejects_symlink_and_fifo_targets() {
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    let decoy_secret = root.join("secret.txt");
    fs::write(&decoy_secret, b"outside-secret").unwrap();

    let fifo = root.join("backing.fifo");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    // 1. Discover a regular file with follow_symlinks = false, then swap it to a symlink before open().
    let target = root.join("victim.txt");
    fs::write(&target, b"legit").unwrap();
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![root.to_path_buf()])).unwrap();
    let (objs, _, errors) = collect_discovery(&source).unwrap();
    assert_eq!(errors, []);
    let victim_obj = objs
        .iter()
        .find(|o| o.file_name.as_deref() == Some("victim.txt"))
        .expect("victim discovered")
        .clone();

    fs::remove_file(&target).unwrap();
    symlink(&decoy_secret, &target).unwrap();
    let err = source
        .open(&victim_obj)
        .expect_err("open with follow_symlinks=false must reject symlink swap");
    assert_eq!(err.to_error_kind(), Some(ErrorKind::Io));

    // With follow_symlinks = true, opening a symlink to a regular file succeeds,
    // while a symlink to a FIFO is rejected via fstat without hanging.
    let follow_source = FsDataSource::new(
        FsDiscoveryConfig::new(vec![root.to_path_buf()]).with_follow_symlinks(true),
    )
    .unwrap();
    let OpenedObject::RandomAccess(ra) = follow_source
        .open(&victim_obj)
        .expect("follow_symlinks=true should open regular symlink target")
    else {
        panic!("expected RandomAccess");
    };
    let mut buf = vec![0u8; usize::try_from(ra.len()).unwrap()];
    ra.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(buf, b"outside-secret");

    let fifo_link = root.join("link_to_fifo.txt");
    symlink(&fifo, &fifo_link).unwrap();
    let forged_fifo_link = DiscoveredObject {
        uri: format!("file://{}", fifo_link.display()),
        source_id: String::from("fs"),
        file_name: Some(String::from("link_to_fifo.txt")),
        extension: Some(String::from("txt")),
        mime_hint: None,
        total_bytes: 0,
        source_fingerprint: None,
        opaque_key: fifo_link.to_string_lossy().into_owned(),
    };
    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let res = follow_source.open(&forged_fifo_link);
        let _ = done_tx.send(res.map(|_| ()));
    });
    let fifo_link_res = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("open on symlink-to-FIFO hung (missing O_NONBLOCK)");
    assert_eq!(
        fifo_link_res.unwrap_err().to_error_kind(),
        Some(ErrorKind::Io)
    );
}

#[cfg(unix)]
#[test]
fn unix_toctou_concurrent_swap_race_never_follows_symlink_or_hangs() {
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    let decoy_secret = root.join("secret.txt");
    fs::write(&decoy_secret, b"outside-secret").unwrap();

    let normal_file = root.join("normal_backing.txt");
    fs::write(&normal_file, b"regular-payload").unwrap();

    let fifo = root.join("backing.fifo");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    // Concurrent TOCTOU race: swap target between regular file, symlink, and FIFO while opening.
    // Must never hang (O_NONBLOCK) and never follow a symlink when follow_symlinks = false (O_NOFOLLOW).
    let race_path = root.join("race_target.txt");
    fs::write(&race_path, b"regular-payload").unwrap();
    let race_source =
        Arc::new(FsDataSource::new(FsDiscoveryConfig::new(vec![root.to_path_buf()])).unwrap());
    let (objs2, _, _) = collect_discovery(&race_source).unwrap();
    let race_obj = objs2
        .into_iter()
        .find(|o| o.file_name.as_deref() == Some("race_target.txt"))
        .expect("race_target discovered");

    let stop_race = Arc::new(AtomicBool::new(false));
    let stop_swapper = Arc::clone(&stop_race);
    let swap_path = race_path;
    let swap_secret = decoy_secret;
    let swap_fifo = fifo;
    let swap_normal = normal_file;
    let swapper = thread::spawn(move || {
        let mut step = 0usize;
        while !stop_swapper.load(Ordering::Relaxed) {
            let tmp_link = swap_path.with_extension(format!("tmp_{step}"));
            let _ = fs::remove_file(&tmp_link);
            match step % 3 {
                0 => {
                    let _ = symlink(&swap_secret, &tmp_link);
                }
                1 => {
                    let _ = fs::hard_link(&swap_fifo, &tmp_link);
                }
                _ => {
                    let _ = fs::hard_link(&swap_normal, &tmp_link);
                }
            }
            let _ = fs::rename(&tmp_link, &swap_path);
            step = step.wrapping_add(1);
        }
    });

    let (race_tx, race_rx) = mpsc::channel();
    let opener_source = Arc::clone(&race_source);
    let opener = thread::spawn(move || {
        for _ in 0..300 {
            if let Ok(OpenedObject::RandomAccess(reader)) = opener_source.open(&race_obj) {
                let mut data = vec![0u8; usize::try_from(reader.len()).unwrap_or(0)];
                if reader.read_exact_at(0, &mut data).is_ok() {
                    assert_eq!(
                        data, b"regular-payload",
                        "TOCTOU opened symlink target instead of regular file!"
                    );
                }
            }
        }
        let _ = race_tx.send(());
    });

    race_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("concurrent TOCTOU open race hung (likely blocked on FIFO without O_NONBLOCK)");
    stop_race.store(true, Ordering::Release);
    swapper.join().unwrap();
    opener.join().unwrap();
}
