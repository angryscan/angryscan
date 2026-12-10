//! Build script tracking optional compile-time builtin public key configuration.

fn main() {
    println!("cargo:rerun-if-env-changed=ADS_BUILTIN_PUBKEY_HEX");
    if let Ok(raw) = std::env::var("ADS_BUILTIN_PUBKEY_HEX") {
        for token in raw.split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';') {
            if token.is_empty() {
                continue;
            }
            assert!(
                token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
                "each key in ADS_BUILTIN_PUBKEY_HEX must be a 64-character hex string (32-byte Ed25519 public key)"
            );
        }
    }
}
