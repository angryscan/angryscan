//! Typed secret indirection references (`vault:<key>`, `env:<VAR>`, `file:<path>`, `prompt`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ConfigError;

/// Typed secret indirection reference persisted in `connections/<id>.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretRef {
    /// Reference to a secret stored in the encrypted workspace vault (`vault:<key>`).
    Vault {
        /// Secret key validated by [`ads_reveal::validate_secret_key`].
        key: String,
    },
    /// Reference to an environment variable (`env:<VAR>`).
    Env {
        /// ASCII identifier `[A-Za-z_][A-Za-z0-9_]*`.
        var: String,
    },
    /// Reference to a secret file on disk (`file:<path>`).
    File {
        /// Non-empty file path without NUL bytes or leading/trailing whitespace.
        path: String,
    },
    /// Interactive prompt reference (`prompt`).
    Prompt,
}

impl SecretRef {
    /// Parses a canonical secret reference string (`vault:<key>`, `env:<VAR>`, `file:<path>`, or `prompt`).
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        if raw == "prompt" {
            return Ok(Self::Prompt);
        }
        if let Some(key) = raw.strip_prefix("vault:") {
            ads_reveal::validate_secret_key(key).map_err(|err| ConfigError::InvalidSecretRef {
                raw: raw.to_owned(),
                reason: err.to_string(),
            })?;
            return Ok(Self::Vault {
                key: key.to_owned(),
            });
        }
        if let Some(var) = raw.strip_prefix("env:") {
            if !is_valid_env_var_name(var) {
                return Err(ConfigError::InvalidSecretRef {
                    raw: raw.to_owned(),
                    reason: String::from(
                        "environment variable name must match ASCII [A-Za-z_][A-Za-z0-9_]*",
                    ),
                });
            }
            return Ok(Self::Env {
                var: var.to_owned(),
            });
        }
        if let Some(path) = raw.strip_prefix("file:") {
            if path.is_empty() || path != path.trim() || path.contains('\0') {
                return Err(ConfigError::InvalidSecretRef {
                    raw: raw.to_owned(),
                    reason: String::from(
                        "file secret path must be non-empty, without NUL bytes or leading/trailing whitespace",
                    ),
                });
            }
            return Ok(Self::File {
                path: path.to_owned(),
            });
        }

        Err(ConfigError::PlaintextSecretRejected {
            field: String::from("secret_ref"),
            reason: String::from(
                "secret value must use a typed reference scheme (vault:<key>, env:<VAR>, file:<path>, or prompt)",
            ),
        })
    }
}

fn is_valid_env_var_name(var: &str) -> bool {
    let mut bytes = var.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault { key } => write!(f, "vault:{key}"),
            Self::Env { var } => write!(f, "env:{var}"),
            Self::File { path } => write!(f, "file:{path}"),
            Self::Prompt => f.write_str("prompt"),
        }
    }
}

impl FromStr for SecretRef {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SecretRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretRefVisitor;

        impl serde::de::Visitor<'_> for SecretRefVisitor {
            type Value = SecretRef;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a secret reference string (vault:<key>, env:<VAR>, file:<path>, or prompt)",
                )
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                SecretRef::parse(value).map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_str(SecretRefVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_roundtrips_all_valid_variants() {
        #[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
        struct Wrap {
            secret: SecretRef,
        }

        let cases = [
            (
                "vault:pg_prod.db-1",
                SecretRef::Vault {
                    key: String::from("pg_prod.db-1"),
                },
            ),
            (
                "env:DB_PASSWORD_1",
                SecretRef::Env {
                    var: String::from("DB_PASSWORD_1"),
                },
            ),
            (
                "env:_PRIVATE",
                SecretRef::Env {
                    var: String::from("_PRIVATE"),
                },
            ),
            (
                "file:/run/secrets/db_pass",
                SecretRef::File {
                    path: String::from("/run/secrets/db_pass"),
                },
            ),
            (
                "file:./secrets/api token.txt",
                SecretRef::File {
                    path: String::from("./secrets/api token.txt"),
                },
            ),
            ("prompt", SecretRef::Prompt),
        ];

        for (raw, expected) in cases {
            let parsed = SecretRef::parse(raw).expect("valid SecretRef");
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
            assert_eq!(raw.parse::<SecretRef>().expect("FromStr"), expected);

            let encoded = toml::to_string(&Wrap {
                secret: expected.clone(),
            })
            .expect("serialize");
            let decoded: Wrap = toml::from_str(&encoded).expect("deserialize");
            assert_eq!(decoded.secret, expected);
        }
    }

    #[test]
    fn rejects_plaintext_without_leaking_secret_value() {
        for raw in [
            "s3cr3t",
            "raw-pass",
            "",
            "   ",
            "PROMPT",
            "prompt:extra",
            " prompt",
            "vault",
            "https://user:pass@host/db",
        ] {
            let err = SecretRef::parse(raw).expect_err("must reject bare/unknown string");
            assert!(
                matches!(err, ConfigError::PlaintextSecretRejected { .. }),
                "expected PlaintextSecretRejected for {raw:?}, got {err:?}"
            );
            let msg = err.to_string();
            if !raw.trim().is_empty() && raw.trim() != "prompt" && raw != "vault" {
                assert!(
                    !msg.contains(raw),
                    "error message must not leak raw secret value {raw:?}: {msg}"
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_scheme_targets_with_invalid_secret_ref() {
        let invalid_cases = [
            "vault:",
            "vault:.leading",
            "vault:-leading",
            "vault:bad..key",
            "vault:bad/key",
            "vault:bad key",
            &format!("vault:{}", "a".repeat(129)),
            "env:",
            "env:1STARTS_WITH_DIGIT",
            "env:BAD-DASH",
            "env:BAD.DOT",
            "env:BAD SPACE",
            "file:",
            "file:   ",
            "file: /leading/space",
            "file:/trailing/space ",
            "file:/has\0nul",
        ];

        for raw in invalid_cases {
            let err = SecretRef::parse(raw).expect_err("must reject invalid target");
            assert!(
                matches!(err, ConfigError::InvalidSecretRef { .. }),
                "expected InvalidSecretRef for {raw:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn serde_toml_rejects_plaintext_without_leaking_value() {
        #[derive(Deserialize, Debug)]
        struct Wrap {
            #[allow(dead_code)]
            secret: SecretRef,
        }

        let err = toml::from_str::<Wrap>("secret = \"super-secret-value-123\"")
            .expect_err("must reject plaintext secret during deserialization");
        assert!(
            !err.message().contains("super-secret-value-123"),
            "serde error message must not leak plaintext secret: {}",
            err.message()
        );
        assert!(
            err.message().contains("plaintext secret rejected"),
            "expected PlaintextSecretRejected message, got: {}",
            err.message()
        );
    }
}
