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
    if cfg!(feature = "ffi-test-hooks") {
        cmd.args(["--features", "ffi-test-hooks"]);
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

#[test]
fn c11_full_integration() {
    let root = repo_root();
    let profile_dir = target_profile_dir(&root);
    let lib_path = ensure_full_shared_lib(&root, &profile_dir);

    let tmp = tempfile::tempdir().expect("tempdir");
    let exe_path = tmp.path().join(if cfg!(windows) {
        "c11_full.exe"
    } else {
        "c11_full"
    });
    let c_src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/c11_full.c");
    let spec_c = root.join("spec/c");

    let cc = std::env::var("CC").unwrap_or_else(|_| String::from("cc"));
    let mut cmd = Command::new(&cc);
    cmd.arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-I")
        .arg(&spec_c);
    if cfg!(feature = "ffi-test-hooks") {
        cmd.arg("-DADS_FFI_TEST_HOOKS=1");
    }
    cmd.arg(&c_src).arg(&lib_path).arg("-o").arg(&exe_path);
    if !cfg!(windows) {
        cmd.arg("-lpthread");
    }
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

    let fixtures = root.join("crates/ads-capi-detect/tests/fixtures");
    let run_out = Command::new(&exe_path)
        .arg(fixtures.join("fixture.adspack"))
        .arg(fixtures.join("fixture.pub"))
        .output()
        .expect("run c11_full binary");
    assert!(
        run_out.status.success(),
        "c11_full failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}
