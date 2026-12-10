use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn target_profile_dir(root: &Path) -> PathBuf {
    let target_dir =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);

    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor.parent() == Some(target_dir.as_path()) {
                return ancestor.to_path_buf();
            }
        }
    }

    if cfg!(debug_assertions) {
        target_dir.join("debug")
    } else {
        target_dir.join("release")
    }
}

fn ensure_full_shared_lib(root: &Path, profile_dir: &Path) -> PathBuf {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(root)
        .args(["build", "--offline", "-p", "ads-capi"]);
    if !cfg!(debug_assertions) {
        cmd.arg("--release");
    }
    let status = cmd.status().expect("invoke cargo build for ads-capi");
    assert!(status.success(), "cargo build for ads-capi failed");

    let lib_name = if cfg!(target_os = "macos") {
        "libangryscan.dylib"
    } else if cfg!(target_os = "windows") {
        "angryscan.dll"
    } else {
        "libangryscan.so"
    };
    let lib_path = profile_dir.join(lib_name);
    assert!(
        lib_path.is_file(),
        "expected compiled library at {}",
        lib_path.display()
    );
    lib_path
}

fn resolve_existing_file(raw: &Path, label: &str, root: &Path) -> PathBuf {
    let path = if raw.is_relative() && !raw.exists() {
        let from_root = root.join(raw);
        if from_root.exists() {
            from_root
        } else {
            raw.to_path_buf()
        }
    } else {
        raw.to_path_buf()
    };
    let metadata = std::fs::metadata(&path)
        .unwrap_or_else(|e| panic!("failed to stat {label} path '{}': {e}", path.display()));
    assert!(
        metadata.is_file(),
        "{label} path '{}' is not a regular file",
        path.display()
    );
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("failed to read {label} path '{}': {e}", path.display()));
    path
}

fn require_env_file(name: &str, root: &Path) -> PathBuf {
    let raw = std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} environment variable must be set for e2e_smoke_pack"));
    assert!(
        !raw.trim().is_empty(),
        "{name} environment variable must not be empty"
    );
    resolve_existing_file(Path::new(&raw), name, root)
}

fn require_env_pack_paths(root: &Path) -> Vec<PathBuf> {
    if let Ok(raw) = std::env::var("ADS_SMOKE_PACKS")
        && !raw.trim().is_empty()
    {
        let paths: Vec<PathBuf> = std::env::split_paths(&raw)
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| resolve_existing_file(&p, "ADS_SMOKE_PACKS", root))
            .collect();
        assert!(
            !paths.is_empty(),
            "ADS_SMOKE_PACKS must contain at least one pack path"
        );
        return paths;
    }
    vec![require_env_file("ADS_SMOKE_PACK", root)]
}

#[test]
#[ignore = "requires ADS_SMOKE_PACKS (or ADS_SMOKE_PACK) and ADS_SMOKE_PUBKEY environment variables"]
fn e2e_smoke_pack() {
    let root = repo_root();
    let pack_paths = require_env_pack_paths(&root);
    let pub_path = require_env_file("ADS_SMOKE_PUBKEY", &root);
    let profile_dir = target_profile_dir(&root);
    let lib_path = ensure_full_shared_lib(&root, &profile_dir);

    let tmp = tempfile::tempdir().expect("tempdir");
    let exe_path = tmp.path().join(if cfg!(windows) {
        "e2e_smoke_full.exe"
    } else {
        "e2e_smoke_full"
    });
    let c_src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/e2e_smoke_pack.c");
    let spec_c = root.join("spec/c");

    let cc = std::env::var("CC").unwrap_or_else(|_| String::from("cc"));
    let mut cmd = Command::new(&cc);
    cmd.arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-I")
        .arg(&spec_c)
        .arg(&c_src)
        .arg(&lib_path)
        .arg("-o")
        .arg(&exe_path);
    if cfg!(target_os = "linux") || cfg!(target_os = "macos") {
        cmd.arg(format!("-Wl,-rpath,{}", profile_dir.display()));
    }

    let compile_out = cmd.output().expect("run C11 compiler");
    assert!(
        compile_out.status.success(),
        "C11 compilation failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compile_out.stdout),
        String::from_utf8_lossy(&compile_out.stderr)
    );

    let mut run_cmd = Command::new(&exe_path);
    run_cmd.arg(&pub_path);
    for pack_path in &pack_paths {
        run_cmd.arg(pack_path);
    }
    let run_out = run_cmd.output().expect("run e2e_smoke_full binary");
    assert!(
        run_out.status.success(),
        "e2e_smoke_full failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}
