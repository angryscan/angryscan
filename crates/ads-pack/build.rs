//! Build script tracking optional compile-time builtin public key configuration.

fn main() {
    println!("cargo:rerun-if-env-changed=ADS_BUILTIN_PUBKEY_HEX");
    if let Ok(raw) = std::env::var("ADS_BUILTIN_PUBKEY_HEX") {
        let trimmed = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(&raw);
        if !trimmed.is_empty() {
            assert!(
                trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
                "ADS_BUILTIN_PUBKEY_HEX must be a 64-character hex string (32-byte Ed25519 public key)"
            );
        }
    }
}
