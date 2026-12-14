fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_baked_pack)");
    println!("cargo::rerun-if-env-changed=ADS_BAKED_PACK_PATH");

    if let Ok(path) = std::env::var("ADS_BAKED_PACK_PATH")
        && !path.is_empty()
    {
        let raw_path = std::path::Path::new(&path);
        let candidate = if raw_path.is_relative() {
            std::env::var_os("CARGO_MANIFEST_DIR").map_or_else(
                || raw_path.to_path_buf(),
                |dir| std::path::PathBuf::from(dir).join(raw_path),
            )
        } else {
            raw_path.to_path_buf()
        };
        let canonical = std::fs::canonicalize(&candidate).unwrap_or_else(|err| {
            panic!(
                "failed to canonicalize ADS_BAKED_PACK_PATH '{path}' (resolved as '{}'): {err}",
                candidate.display()
            )
        });
        let resolved = canonical.to_str().unwrap_or_else(|| {
            panic!(
                "canonical ADS_BAKED_PACK_PATH '{}' is not valid UTF-8",
                canonical.display()
            )
        });
        println!("cargo::rerun-if-changed={resolved}");
        println!("cargo::rustc-cfg=has_baked_pack");
        println!("cargo::rustc-env=ADS_BAKED_PACK_RESOLVED={resolved}");
    }
}
