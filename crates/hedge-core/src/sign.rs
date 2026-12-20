use crate::error::{Error, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;

/// Domain separation prefix signed ahead of every manifest payload.
pub const MANIFEST_SIGNATURE_DOMAIN: &[u8] = b"hedge-release-v1\0";

/// Public verifying key pinned inside an app.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrustedKey {
    pub key_id: String,
    pub public_key_hex: String,
}

impl TrustedKey {
    /// Parses and validates the Ed25519 verifying key bytes.
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        let bytes = decode_hex_fixed::<32>(&self.public_key_hex, "public_key_hex")?;
        VerifyingKey::from_bytes(&bytes)
            .map_err(|e| Error::InvalidKey(format!("key_id {}: {e}", self.key_id)))
    }
}

/// Set of pinned verifying keys supporting clean key rotation.
#[derive(Clone, Debug, Default)]
pub struct KeyRing {
    keys: BTreeMap<String, VerifyingKey>,
}

impl KeyRing {
    /// Builds a validated key ring from one or more trusted public keys.
    pub fn from_trusted(trusted: &[TrustedKey]) -> Result<Self> {
        if trusted.is_empty() {
            return Err(Error::InvalidConfig(
                "at least one trusted signing key is required".to_owned(),
            ));
        }
        let mut keys = BTreeMap::new();
        for item in trusted {
            if item.key_id.trim().is_empty() {
                return Err(Error::InvalidConfig("key_id must not be empty".to_owned()));
            }
            let vk = item.verifying_key()?;
            if keys.insert(item.key_id.clone(), vk).is_some() {
                return Err(Error::InvalidConfig(format!(
                    "duplicate trusted key_id: {}",
                    item.key_id
                )));
            }
        }
        Ok(Self { keys })
    }

    /// Verifies raw manifest bytes against a detached signature envelope.
    pub fn verify_manifest(&self, raw_manifest: &[u8], sig: &SignatureEnvelope) -> Result<()> {
        let key = self
            .keys
            .get(&sig.key_id)
            .ok_or_else(|| Error::UnknownKeyId(sig.key_id.clone()))?;
        let sig_bytes = decode_hex_fixed::<64>(&sig.signature_hex, "signature_hex")?;
        let signature = Signature::from_bytes(&sig_bytes);
        let mut message = Vec::with_capacity(MANIFEST_SIGNATURE_DOMAIN.len() + raw_manifest.len());
        message.extend_from_slice(MANIFEST_SIGNATURE_DOMAIN);
        message.extend_from_slice(raw_manifest);
        key.verify_strict(&message, &signature)
            .map_err(|_| Error::BadSignature)
    }
}

/// Detached signature envelope stored alongside `release.json` (as `release.json.sig`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignatureEnvelope {
    pub schema: u32,
    pub key_id: String,
    pub signature_hex: String,
}

/// Ed25519 signing keypair used by maintainers / release automation.
///
/// The `Debug` implementation intentionally redacts private key material.
#[derive(Clone, Serialize, Deserialize)]
pub struct SigningKeyPair {
    pub key_id: String,
    pub secret_key_hex: String,
    pub public_key_hex: String,
}

impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("key_id", &self.key_id)
            .field("public_key_hex", &self.public_key_hex)
            .field("secret_key_hex", &"<redacted>")
            .finish()
    }
}

impl SigningKeyPair {
    /// Generates a fresh Ed25519 signing keypair using OS randomness.
    pub fn generate(key_id: impl Into<String>) -> Result<Self> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err(Error::InvalidConfig("key_id must not be empty".to_owned()));
        }
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|e| Error::InvalidKey(format!("OS randomness unavailable: {e}")))?;
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        Ok(Self {
            key_id,
            secret_key_hex: hex::encode(signing.to_bytes()),
            public_key_hex: hex::encode(verifying.to_bytes()),
        })
    }

    /// Returns the matching public [`TrustedKey`] suitable for embedding in apps.
    #[must_use]
    pub fn trusted_key(&self) -> TrustedKey {
        TrustedKey {
            key_id: self.key_id.clone(),
            public_key_hex: self.public_key_hex.clone(),
        }
    }

    /// Signs raw manifest bytes with domain separation (`hedge-release-v1\0`).
    pub fn sign_manifest(&self, raw_manifest: &[u8]) -> Result<SignatureEnvelope> {
        let seed = decode_hex_fixed::<32>(&self.secret_key_hex, "secret_key_hex")?;
        let signing = SigningKey::from_bytes(&seed);
        let derived_pub = hex::encode(signing.verifying_key().to_bytes());
        if derived_pub != self.public_key_hex {
            return Err(Error::InvalidKey(
                "public_key_hex does not match secret_key_hex".to_owned(),
            ));
        }
        let mut message = Vec::with_capacity(MANIFEST_SIGNATURE_DOMAIN.len() + raw_manifest.len());
        message.extend_from_slice(MANIFEST_SIGNATURE_DOMAIN);
        message.extend_from_slice(raw_manifest);
        let signature = signing.sign(&message);
        Ok(SignatureEnvelope {
            schema: 1,
            key_id: self.key_id.clone(),
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }
}

/// Computes lowercase hex SHA-256 of an in-memory slice.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Streams a reader up to `max_bytes`, returning `(bytes_read, sha256_hex)`.
pub fn sha256_reader(mut reader: impl Read, max_bytes: u64) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16384];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(Error::SizeLimitExceeded {
                actual: total,
                limit: max_bytes,
            });
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Validates a 64-character lowercase hexadecimal SHA-256 string.
pub fn validate_sha256_hex(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::InvalidHex {
            field: "sha256",
            detail: "expected 64 lowercase hex characters".to_owned(),
        });
    }
    Ok(())
}

fn decode_hex_fixed<const N: usize>(value: &str, field: &'static str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    hex::decode_to_slice(value, &mut out).map_err(|e| Error::InvalidHex {
        field,
        detail: e.to_string(),
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_key_rotation() {
        let k1 = SigningKeyPair::generate("release-2026-12").unwrap();
        let k2 = SigningKeyPair::generate("release-2027-01").unwrap();
        let ring = KeyRing::from_trusted(&[k1.trusted_key(), k2.trusted_key()]).unwrap();

        let payload = br#"{"schema":1,"app_id":"acme"}"#;
        let sig1 = k1.sign_manifest(payload).unwrap();
        let sig2 = k2.sign_manifest(payload).unwrap();

        ring.verify_manifest(payload, &sig1).unwrap();
        ring.verify_manifest(payload, &sig2).unwrap();

        let tampered = br#"{"schema":1,"app_id":"evil"}"#;
        assert!(matches!(
            ring.verify_manifest(tampered, &sig1),
            Err(Error::BadSignature)
        ));

        let unknown = SigningKeyPair::generate("unknown-key").unwrap();
        let sig_unknown = unknown.sign_manifest(payload).unwrap();
        assert!(matches!(
            ring.verify_manifest(payload, &sig_unknown),
            Err(Error::UnknownKeyId(_))
        ));
    }

    #[test]
    fn debug_redacts_secret_key() {
        let kp = SigningKeyPair::generate("test-key").unwrap();
        let rendered = format!("{kp:?}");
        assert!(!rendered.contains(&kp.secret_key_hex));
        assert!(rendered.contains("<redacted>"));
    }
}
