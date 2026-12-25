use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::prelude::*;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use zeroize::Zeroize;

/// Binary magic header for encrypted Hearth key files on disk.
pub const VAULT_MAGIC: &[u8; 16] = b"HEARTH_VAULT_V1\0";
/// String prefix for ChaCha20-Poly1305 encrypted message fields stored in SQLite (`chat.db`).
pub const DB_FIELD_PREFIX: &str = "HEARTH_DB_V1:";
/// Binary prefix for ChaCha20-Poly1305 encrypted BLOBs stored in SQLite (`chat.db`).
pub const DB_BLOB_MAGIC: &[u8; 16] = b"HEARTH_DB_BIN1\0\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 16 + SALT_LEN + NONCE_LEN;
/// Bytes `seal_db_bytes` adds to a value: magic, nonce, and authentication tag.
pub const DB_BLOB_OVERHEAD: usize = 16 + NONCE_LEN + 16;

/// OWASP-recommended Argon2id parameters for production key storage (64 MiB, 3 iterations).
const PROD_M_COST_KIB: u32 = 65_536;
const PROD_T_COST: u32 = 3;
const PROD_P_COST: u32 = 1;

/// At-rest encryption manager for Hearth secrets (`identity.key`, `encryption.key`, `mls_store.json`)
/// and SQLite decrypted message cache (`circle_messages.content`).
///
/// When `HEARTH_PASSPHRASE` is set:
/// - Key files are sealed using Argon2id + ChaCha20-Poly1305 (`HEARTH_VAULT_V1`).
/// - A cached 32-byte DB field key is derived once via Argon2id + `vault.salt` so
///   `circle_messages.content` rows are AEAD-encrypted (`HEARTH_DB_V1:...`) with zero per-row KDF latency.
/// - Opening any sealed file or DB field without the right passphrase fails closed.
pub struct Vault {
    passphrase: Option<String>,
    db_key: Option<[u8; 32]>,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl Drop for Vault {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.passphrase {
            p.zeroize();
        }
        if let Some(ref mut k) = self.db_key {
            k.zeroize();
        }
    }
}

impl Vault {
    pub fn from_env() -> Result<Self, String> {
        let passphrase = std::env::var("HEARTH_PASSPHRASE")
            .ok()
            .filter(|s| !s.is_empty());
        Self::new_with_salt_path(
            passphrase,
            Some(Path::new("vault.salt")),
            PROD_M_COST_KIB,
            PROD_T_COST,
            PROD_P_COST,
        )
    }

    fn new_with_salt_path(
        passphrase: Option<String>,
        salt_path: Option<&Path>,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<Self, String> {
        let mut vault = Self {
            passphrase,
            db_key: None,
            m_cost_kib,
            t_cost,
            p_cost,
        };

        if let Some(pass) = vault.passphrase.clone() {
            let salt = match salt_path {
                Some(p) if p.exists() => {
                    let bytes = fs::read(p)
                        .map_err(|e| format!("failed to read {}: {e}", p.display()))?;
                    let arr: [u8; SALT_LEN] = bytes
                        .try_into()
                        .map_err(|_| "invalid vault.salt length (expected 16 bytes)".to_string())?;
                    arr
                }
                Some(p) => {
                    let mut arr = [0u8; SALT_LEN];
                    rand::rngs::OsRng.fill_bytes(&mut arr);
                    fs::write(p, &arr)
                        .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
                    arr
                }
                None => [0x5Au8; SALT_LEN],
            };
            let derived = vault.derive_key(&pass, &salt)?;
            vault.db_key = Some(derived);
        }

        Ok(vault)
    }

    pub fn is_encrypted(&self) -> bool {
        self.passphrase.is_some()
    }

    pub fn is_sealed(bytes: &[u8]) -> bool {
        bytes.len() >= HEADER_LEN && &bytes[..16] == VAULT_MAGIC
    }

    pub fn is_sealed_db_field(value: &str) -> bool {
        value.starts_with(DB_FIELD_PREFIX)
    }

    /// Encrypt a UTF-8 SQLite field (such as `circle_messages.content`) with ChaCha20-Poly1305
    /// bound to `aad` (e.g., `envelope_id`) so rows cannot be tampered with or swapped.
    pub fn seal_db_text(&self, plaintext: &str, aad: &[u8]) -> Result<String, String> {
        let Some(ref db_key) = self.db_key else {
            return Ok(plaintext.to_string());
        };
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(db_key));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad,
                },
            )
            .map_err(|_| "db field encryption failed".to_string())?;

        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!("{DB_FIELD_PREFIX}{}", BASE64_STANDARD.encode(combined)))
    }

    /// Decrypt a UTF-8 SQLite field sealed by `seal_db_text`. Fails closed on wrong passphrase
    /// or tampered/swapped row AAD.
    pub fn open_db_text(&self, stored: &str, aad: &[u8]) -> Result<String, String> {
        let Some(encoded) = stored.strip_prefix(DB_FIELD_PREFIX) else {
            return Ok(stored.to_string());
        };
        let db_key = self
            .db_key
            .as_ref()
            .ok_or("encrypted db message requires HEARTH_PASSPHRASE")?;
        let combined = BASE64_STANDARD
            .decode(encoded)
            .map_err(|_| "corrupt base64 in encrypted db field")?;
        if combined.len() <= NONCE_LEN {
            return Err("truncated encrypted db field".into());
        }
        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_LEN);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(db_key));
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| "db field decryption failed (wrong passphrase or tampered row)")?;
        String::from_utf8(plaintext).map_err(|_| "decrypted db field is not valid UTF-8".into())
    }

    pub fn is_sealed_db_blob(value: &[u8]) -> bool {
        value.starts_with(DB_BLOB_MAGIC)
    }

    /// Binary counterpart of `seal_db_text`, for SQLite BLOBs such as attachment chunks:
    /// `DB_BLOB_MAGIC || nonce || ciphertext`, under the cached `db_key`. Unlike `seal_bytes`, it
    /// does not run Argon2id on each call.
    ///
    /// Without a passphrase the bytes are stored **as they are**, as `seal_db_text` does. Anyone
    /// who can read `chat.db` can then read them.
    pub fn seal_db_bytes(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let Some(ref db_key) = self.db_key else {
            return Ok(plaintext.to_vec());
        };
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

        let ciphertext = ChaCha20Poly1305::new(Key::from_slice(db_key))
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| "db blob encryption failed".to_string())?;

        let mut out = Vec::with_capacity(plaintext.len() + DB_BLOB_OVERHEAD);
        out.extend_from_slice(DB_BLOB_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Open a BLOB sealed by `seal_db_bytes`. Fails on a wrong or missing passphrase, a modified
    /// value, or a different `aad`.
    ///
    /// A value without the magic prefix is returned unchanged, so rows written before a passphrase
    /// was set stay readable. Such a value is not authenticated here; the caller must check it.
    pub fn open_db_bytes(&self, stored: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let Some(sealed) = stored.strip_prefix(DB_BLOB_MAGIC) else {
            return Ok(stored.to_vec());
        };
        let db_key = self
            .db_key
            .as_ref()
            .ok_or("encrypted db blob requires HEARTH_PASSPHRASE")?;
        if sealed.len() < NONCE_LEN {
            return Err("truncated encrypted db blob".into());
        }
        let (nonce_bytes, ciphertext) = sealed.split_at(NONCE_LEN);
        ChaCha20Poly1305::new(Key::from_slice(db_key))
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| "db blob decryption failed (wrong passphrase or tampered row)".into())
    }

    fn derive_key(&self, passphrase: &str, salt: &[u8; SALT_LEN]) -> Result<[u8; 32], String> {
        let params = Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| format!("invalid Argon2id params: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = [0u8; 32];
        argon2
            .hash_password_into(passphrase.as_bytes(), salt, &mut key)
            .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
        Ok(key)
    }

    pub fn seal_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let Some(ref pass) = self.passphrase else {
            return Ok(plaintext.to_vec());
        };

        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

        let mut key_bytes = self.derive_key(pass, &salt)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        key_bytes.zeroize();

        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(VAULT_MAGIC);
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| "vault encryption failed".to_string())?;

        let mut out = header;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn open_bytes(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        if !Self::is_sealed(raw) {
            return Ok(raw.to_vec());
        }

        let pass = self.passphrase.as_deref().ok_or(
            "vault file is encrypted (HEARTH_VAULT_V1) — set HEARTH_PASSPHRASE to unlock",
        )?;

        let header = &raw[..HEADER_LEN];
        let salt: [u8; SALT_LEN] = raw[16..16 + SALT_LEN].try_into().unwrap();
        let nonce_bytes: [u8; NONCE_LEN] = raw[16 + SALT_LEN..HEADER_LEN].try_into().unwrap();
        let ciphertext = &raw[HEADER_LEN..];

        let mut key_bytes = self.derive_key(pass, &salt)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        key_bytes.zeroize();

        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| "vault decryption failed (wrong HEARTH_PASSPHRASE or tampered file)".into())
    }

    /// Read a secret file, decrypting if sealed. If the file was legacy plaintext and
    /// `HEARTH_PASSPHRASE` is set, transparently re-seals it on disk (automatic migration).
    pub fn read_secret_file(&self, path: &Path) -> Result<Vec<u8>, String> {
        let raw = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let was_sealed = Self::is_sealed(&raw);
        let plaintext = self.open_bytes(&raw)?;

        if !was_sealed && self.is_encrypted() {
            self.write_secret_file(path, &plaintext)?;
        }
        Ok(plaintext)
    }

    /// Atomically write a secret file (encrypted when `HEARTH_PASSPHRASE` is set).
    pub fn write_secret_file(&self, path: &Path, plaintext: &[u8]) -> Result<(), String> {
        let sealed = self.seal_bytes(plaintext)?;
        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, &sealed)
            .map_err(|e| format!("failed to write temp {}: {e}", tmp_path.display()))?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed to commit {}: {e}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn test_vault(passphrase: Option<&str>) -> Vault {
    Vault::new_with_salt_path(passphrase.map(str::to_string), None, 1024, 1, 1).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_wrong_passphrase_rejected() {
        let vault = test_vault(Some("correct-horse-battery-staple"));
        let secret = b"super-secret-ml-dsa-44-and-ed25519-keys";
        let sealed = vault.seal_bytes(secret).unwrap();

        assert!(Vault::is_sealed(&sealed));
        assert_ne!(&sealed[HEADER_LEN..], secret);
        assert_eq!(vault.open_bytes(&sealed).unwrap(), secret);

        // Wrong passphrase fails closed
        let wrong = test_vault(Some("wrong-passphrase"));
        assert!(wrong.open_bytes(&sealed).is_err());

        // Missing passphrase fails closed on sealed data
        let unlocked = test_vault(None);
        assert!(unlocked.open_bytes(&sealed).is_err());

        // Tampered header/salt (AAD) or ciphertext fails AEAD authentication
        let mut tampered_aad = sealed.clone();
        tampered_aad[17] ^= 0xFF;
        assert!(vault.open_bytes(&tampered_aad).is_err());

        let mut tampered_ct = sealed.clone();
        *tampered_ct.last_mut().unwrap() ^= 0x01;
        assert!(vault.open_bytes(&tampered_ct).is_err());
    }

    #[test]
    fn db_text_encryption_binds_envelope_aad_and_fails_closed() {
        let vault = test_vault(Some("my-db-passphrase"));
        let sealed = vault
            .seal_db_text("Private neighborhood meeting at 7pm", b"env-123")
            .unwrap();
        assert!(Vault::is_sealed_db_field(&sealed));
        assert!(!sealed.contains("neighborhood"));
        assert_eq!(
            vault.open_db_text(&sealed, b"env-123").unwrap(),
            "Private neighborhood meeting at 7pm"
        );

        // Swapping encrypted text to a different envelope_id (AAD) fails
        assert!(vault.open_db_text(&sealed, b"env-999").is_err());

        // Wrong or missing passphrase fails closed
        assert!(test_vault(Some("other")).open_db_text(&sealed, b"env-123").is_err());
        assert!(test_vault(None).open_db_text(&sealed, b"env-123").is_err());
    }

    #[test]
    fn db_blob_encryption_round_trips_and_fails_closed() {
        let vault = test_vault(Some("my-db-passphrase"));
        for plaintext in [&b""[..], b"\x00\xFFbinary", &[7u8; 100_000]] {
            let sealed = vault.seal_db_bytes(plaintext, b"file-a/0").unwrap();
            assert!(Vault::is_sealed_db_blob(&sealed));
            assert_eq!(sealed.len(), plaintext.len() + DB_BLOB_OVERHEAD);
            assert_eq!(vault.open_db_bytes(&sealed, b"file-a/0").unwrap(), plaintext);
            // A fresh nonce each time
            assert_ne!(vault.seal_db_bytes(plaintext, b"file-a/0").unwrap(), sealed);
        }

        let sealed = vault.seal_db_bytes(b"secret chunk", b"file-a/0").unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"secret"));

        // Different associated data, wrong passphrase, and missing passphrase
        assert!(vault.open_db_bytes(&sealed, b"file-a/1").is_err());
        assert!(test_vault(Some("other")).open_db_bytes(&sealed, b"file-a/0").is_err());
        assert!(test_vault(None).open_db_bytes(&sealed, b"file-a/0").is_err());

        // Any changed or missing byte after the magic
        for i in DB_BLOB_MAGIC.len()..sealed.len() {
            let mut tampered = sealed.clone();
            tampered[i] ^= 1;
            assert!(vault.open_db_bytes(&tampered, b"file-a/0").is_err(), "byte {i}");
            assert!(vault.open_db_bytes(&sealed[..i], b"file-a/0").is_err(), "length {i}");
        }
    }

    #[test]
    fn db_blobs_are_stored_as_is_without_a_passphrase() {
        let stored = test_vault(None).seal_db_bytes(b"plain", b"aad").unwrap();
        assert_eq!(stored, b"plain");
        // Still readable after a passphrase is set
        assert_eq!(test_vault(Some("later")).open_db_bytes(&stored, b"aad").unwrap(), b"plain");
    }
}
