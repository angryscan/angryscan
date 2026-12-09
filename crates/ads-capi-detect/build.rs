fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_baked_pack)");
    println!("cargo::rerun-if-env-changed=ADS_BAKED_PACK_PATH");

    if let Ok(path) = std::env::var("ADS_BAKED_PACK_PATH")
        && !path.is_empty()
    {
        println!("cargo::rerun-if-changed={path}");
        println!("cargo::rustc-cfg=has_baked_pack");
        println!("cargo::rustc-env=ADS_BAKED_PACK_RESOLVED={path}");
    }
}
