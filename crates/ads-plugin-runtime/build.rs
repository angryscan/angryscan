fn main() {
    let target = std::env::var("TARGET").unwrap_or_else(|_| String::from("unknown"));
    println!("cargo:rustc-env=ADS_HOST_TARGET_TRIPLE={target}");
    println!("cargo:rerun-if-env-changed=TARGET");
}
