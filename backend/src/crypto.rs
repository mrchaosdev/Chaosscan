//! AES-256-GCM envelope encryption for scan credentials (`custom_headers`,
//! `login_config`) at rest. These fields carry live secrets (cookies, bearer
//! tokens, login passwords) that the worker needs in plaintext to perform the
//! scan, so they cannot be hashed — only encrypted and decrypted with a key
//! the operator controls via `RULESCAN_CREDENTIAL_KEY`.

use aes_gcm::{
    aead::{rand_core::RngCore, Aead, OsRng},
    Aes256Gcm, KeyInit, Nonce,
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Parses a credential key from either 64 hex chars or base64, both decoding
/// to exactly 32 bytes. Returns an error (never silently truncates/pads) so a
/// misconfigured key fails loudly at startup instead of degrading silently.
pub fn parse_key(raw: &str) -> Result<[u8; KEY_LEN]> {
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex_decode(trimmed)?
    } else {
        STANDARD
            .decode(trimmed)
            .context("RULESCAN_CREDENTIAL_KEY must be 64 hex characters or base64, decoding to 32 bytes")?
    };
    if bytes.len() != KEY_LEN {
        bail!(
            "RULESCAN_CREDENTIAL_KEY must decode to exactly {KEY_LEN} bytes, got {}",
            bytes.len()
        );
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("invalid hex in credential key"))
        .collect()
}

/// Encrypts a JSON value into `base64(nonce || ciphertext || tag)`. Each call
/// draws a fresh random nonce, so encrypting the same value twice yields
/// different ciphertext.
pub fn encrypt_json(key: &[u8; KEY_LEN], value: &serde_json::Value) -> Result<String> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = serde_json::to_vec(value).context("failed to serialize credential value")?;
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|_| anyhow::anyhow!("credential encryption failed"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(STANDARD.encode(out))
}

/// Reverses [`encrypt_json`]. Fails on a wrong key or tampered ciphertext
/// (GCM's authentication tag check), and on truncated/malformed input.
pub fn decrypt_json(key: &[u8; KEY_LEN], blob: &str) -> Result<serde_json::Value> {
    let raw = STANDARD
        .decode(blob.trim())
        .context("invalid base64 in encrypted credential blob")?;
    if raw.len() < NONCE_LEN {
        bail!("encrypted credential blob is shorter than the nonce");
    }
    let (nonce_bytes, ciphertext) = raw.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| anyhow::anyhow!("failed to decrypt credential blob (wrong key or tampered data)"))?;
    serde_json::from_slice(&plaintext).context("decrypted credential blob is not valid JSON")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; KEY_LEN] {
        [7u8; KEY_LEN]
    }

    #[test]
    fn roundtrip_preserves_value() {
        let key = test_key();
        let value = serde_json::json!({"Authorization": "Bearer secret-token", "n": 1});
        let blob = encrypt_json(&key, &value).unwrap();
        let decrypted = decrypt_json(&key, &blob).unwrap();
        assert_eq!(decrypted, value);
    }

    #[test]
    fn same_value_encrypts_differently_each_time() {
        let key = test_key();
        let value = serde_json::json!({"a": "b"});
        let blob1 = encrypt_json(&key, &value).unwrap();
        let blob2 = encrypt_json(&key, &value).unwrap();
        assert_ne!(blob1, blob2, "nonce reuse would make ciphertext deterministic");
    }

    #[test]
    fn wrong_key_fails_to_decrypt() {
        let value = serde_json::json!({"password": "hunter2"});
        let blob = encrypt_json(&test_key(), &value).unwrap();
        let wrong_key = [9u8; KEY_LEN];
        assert!(decrypt_json(&wrong_key, &blob).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails_auth_tag_check() {
        let key = test_key();
        let value = serde_json::json!({"password": "hunter2"});
        let mut blob = encrypt_json(&key, &value).unwrap();
        blob.pop();
        blob.push(if blob.ends_with('A') { 'B' } else { 'A' });
        assert!(decrypt_json(&key, &blob).is_err());
    }

    #[test]
    fn parse_key_accepts_hex_and_base64() {
        let hex = "00".repeat(KEY_LEN);
        assert_eq!(parse_key(&hex).unwrap(), [0u8; KEY_LEN]);

        let b64 = STANDARD.encode([1u8; KEY_LEN]);
        assert_eq!(parse_key(&b64).unwrap(), [1u8; KEY_LEN]);
    }

    #[test]
    fn parse_key_rejects_wrong_length() {
        assert!(parse_key("too-short").is_err());
        assert!(parse_key(&STANDARD.encode([1u8; 16])).is_err());
    }
}
