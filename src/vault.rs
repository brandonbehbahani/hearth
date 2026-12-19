use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use zeroize::Zeroize;

/// Binary magic header for encrypted Hearth key files on disk.
pub const VAULT_MAGIC: &[u8; 16] = b"HEARTH_VAULT_V1\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 16 + SALT_LEN + NONCE_LEN;

/// OWASP-recommended Argon2id parameters for production key storage (64 MiB, 3 iterations).
const PROD_M_COST_KIB: u32 = 65_536;
const PROD_T_COST: u32 = 3;
const PROD_P_COST: u32 = 1;

/// At-rest encryption manager for Hearth secrets (`identity.key`, `encryption.key`, `mls_store.json`).
///
/// When `HEARTH_PASSPHRASE` is set, all secret files are sealed using Argon2id + ChaCha20-Poly1305
/// with authenticated associated data covering the file header, salt, and nonce.
/// If a file on disk is already sealed (`HEARTH_VAULT_V1`) and no passphrase is provided,
/// opening fails closed rather than silently bypassing encryption.
pub struct Vault {
    passphrase: Option<String>,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl Drop for Vault {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.passphrase {
            p.zeroize();
        }
    }
}

impl Vault {
    pub fn from_env() -> Self {
        let passphrase = std::env::var("HEARTH_PASSPHRASE")
            .ok()
            .filter(|s| !s.is_empty());
        Self {
            passphrase,
            m_cost_kib: PROD_M_COST_KIB,
            t_cost: PROD_T_COST,
            p_cost: PROD_P_COST,
        }
    }

    pub fn is_encrypted(&self) -> bool {
        self.passphrase.is_some()
    }

    pub fn is_sealed(bytes: &[u8]) -> bool {
        bytes.len() >= HEADER_LEN && &bytes[..16] == VAULT_MAGIC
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
mod tests {
    use super::*;

    fn fast_vault(passphrase: Option<&str>) -> Vault {
        Vault {
            passphrase: passphrase.map(str::to_string),
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn seal_open_roundtrip_and_wrong_passphrase_rejected() {
        let vault = fast_vault(Some("correct-horse-battery-staple"));
        let secret = b"super-secret-ml-dsa-44-and-ed25519-keys";
        let sealed = vault.seal_bytes(secret).unwrap();

        assert!(Vault::is_sealed(&sealed));
        assert_ne!(&sealed[HEADER_LEN..], secret);
        assert_eq!(vault.open_bytes(&sealed).unwrap(), secret);

        // Wrong passphrase fails closed
        let wrong = fast_vault(Some("wrong-passphrase"));
        assert!(wrong.open_bytes(&sealed).is_err());

        // Missing passphrase fails closed on sealed data
        let unlocked = fast_vault(None);
        assert!(unlocked.open_bytes(&sealed).is_err());

        // Tampered header/salt (AAD) or ciphertext fails AEAD authentication
        let mut tampered_aad = sealed.clone();
        tampered_aad[17] ^= 0xFF;
        assert!(vault.open_bytes(&tampered_aad).is_err());

        let mut tampered_ct = sealed.clone();
        *tampered_ct.last_mut().unwrap() ^= 0x01;
        assert!(vault.open_bytes(&tampered_ct).is_err());
    }
}
