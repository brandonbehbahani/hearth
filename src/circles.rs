use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::prelude::*;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::OpenMlsProvider;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, SqliteConnection, SqliteExecutor, SqlitePool};
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

use crate::attachments::{self, AttachmentManifest, PendingUpload, ATTACHMENT_PAYLOAD_TYPE};
use crate::bridges::{BridgeShareAttestation, VouchedIntroduction};
use crate::qr::safety_number_with_qr;
use crate::transfer::SignedMessage;
use crate::vault::Vault;
use crate::{decode_hex_32, decode_hex_64, is_valid_onion_address, parse_verifying_key, push_len_prefixed};

/// Hybrid Post-Quantum MLS Ciphersuite:
/// - Key Encapsulation: X-Wing (ML-KEM-768 + X25519 hybrid)
/// - AEAD: ChaCha20-Poly1305 (256-bit key)
/// - Hash/KDF: SHA-384
/// - Signatures: ML-DSA-44 (NIST FIPS 204)
pub const CIRCLE_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

pub const DEFAULT_TRUST_POLICY: &str = "member_vouch";
pub const INVITE_URI_PREFIX: &str = "hearth://circle-invite/v1/";

const PEER_ID_DOMAIN: &[u8] = b"hearth-peer-v1\0";
const INVITE_ID_DOMAIN: &[u8] = b"hearth-invite-id-v1\0";
const INVITE_SIG_DOMAIN: &[u8] = b"hearth-circle-invite-v1\0";
const JOIN_REQ_SIG_DOMAIN: &[u8] = b"hearth-circle-join-req-v1\0";
const JOIN_RESP_SIG_DOMAIN: &[u8] = b"hearth-circle-join-resp-v1\0";
const ENVELOPE_ID_DOMAIN: &[u8] = b"hearth-envelope-v1\0";
const MLS_SIGNER_PUB_KEY_ID: &[u8] = b"hearth-local-mls-mldsa44-pk-v1";

/// How many of a Circle's newest messages `list_messages` returns to the UI.
const MESSAGE_LIST_LIMIT: i64 = 200;

pub const PADDING_BUCKETS: [usize; 5] = [1024, 4096, 16384, 65536, 524_288];

/// Derive a stable, transport-independent PeerId from an Ed25519 verifying key.
pub fn derive_peer_id(ed25519_pk_bytes: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PEER_ID_DOMAIN);
    hasher.update(ed25519_pk_bytes);
    hex::encode(hasher.finalize().as_bytes())
}

pub fn derive_invite_id(invite_secret_hex: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVITE_ID_DOMAIN);
    hasher.update(invite_secret_hex.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

pub fn compute_envelope_id(
    circle_id: &str,
    epoch: u64,
    kind: &str,
    parents: &[String],
    mls_ciphertext: &[u8],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ENVELOPE_ID_DOMAIN);
    let mut buf = Vec::with_capacity(128);
    push_len_prefixed(&mut buf, circle_id.as_bytes());
    buf.extend_from_slice(&epoch.to_be_bytes());
    push_len_prefixed(&mut buf, kind.as_bytes());
    buf.extend_from_slice(&(parents.len() as u32).to_be_bytes());
    for p in parents {
        push_len_prefixed(&mut buf, p.as_bytes());
    }
    hasher.update(&buf);
    hasher.update(&(mls_ciphertext.len() as u32).to_be_bytes());
    hasher.update(mls_ciphertext);
    hex::encode(hasher.finalize().as_bytes())
}

/// Pad an inner plaintext payload into fixed size buckets so wire ciphertexts
/// resist traffic-size analysis.
pub fn pad_to_bucket(plaintext: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let required = 4usize
        .checked_add(plaintext.len())
        .ok_or("payload too large")?;
    let bucket = PADDING_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= required)
        .ok_or("payload exceeds maximum 512 KiB bucket")?;

    let mut out = vec![0u8; bucket];
    out[..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok((out, bucket))
}

pub fn unpad_from_bucket(padded: &[u8]) -> Result<&[u8], String> {
    if padded.len() < 4 {
        return Err("padded payload too short".into());
    }
    let len = u32::from_be_bytes(padded[..4].try_into().unwrap()) as usize;
    if 4 + len > padded.len() {
        return Err("invalid padded payload length".into());
    }
    Ok(&padded[4..4 + len])
}

/// Initialize the Multi-Circle, MemberVouch, Envelope DAG, and Lantern tables.
pub async fn init_circle_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS circles (
            circle_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            trust_policy TEXT NOT NULL DEFAULT 'member_vouch',
            ciphersuite TEXT NOT NULL,
            current_epoch INTEGER NOT NULL DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS circle_members (
            circle_id TEXT NOT NULL,
            peer_id TEXT NOT NULL,
            onion_address TEXT NOT NULL,
            display_name TEXT NOT NULL,
            signing_public_key TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            vouched_by TEXT NOT NULL,
            joined_epoch INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active',
            verified BOOLEAN NOT NULL DEFAULT 0,
            PRIMARY KEY (circle_id, peer_id),
            FOREIGN KEY(circle_id) REFERENCES circles(circle_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS circle_invites (
            invite_id TEXT PRIMARY KEY,
            circle_id TEXT NOT NULL,
            vouched_by TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            redeemed_by TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(circle_id) REFERENCES circles(circle_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS circle_envelopes (
            envelope_id TEXT PRIMARY KEY,
            circle_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            kind TEXT NOT NULL,
            parents_json TEXT NOT NULL DEFAULT '[]',
            mls_ciphertext BLOB NOT NULL,
            padded_bucket INTEGER NOT NULL DEFAULT 0,
            received_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(circle_id) REFERENCES circles(circle_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS circle_messages (
            envelope_id TEXT PRIMARY KEY,
            circle_id TEXT NOT NULL,
            author_peer_id TEXT NOT NULL,
            author_name TEXT NOT NULL,
            content TEXT NOT NULL,
            client_timestamp TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            shareable BOOLEAN NOT NULL DEFAULT 0,
            FOREIGN KEY(circle_id) REFERENCES circles(circle_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS lanterns (
            lantern_id TEXT PRIMARY KEY,
            circle_id TEXT NOT NULL,
            onion_address TEXT NOT NULL,
            auth_credential TEXT NOT NULL DEFAULT '',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(circle_id) REFERENCES circles(circle_id) ON DELETE CASCADE
        );

        -- One row per attachment manifest. AUTOINCREMENT, so an upload that was deleted midway
        -- cannot write its remaining chunks into a newer row that reused its ID.
        CREATE TABLE IF NOT EXISTS circle_attachments (
            local_id INTEGER PRIMARY KEY AUTOINCREMENT,
            circle_id TEXT NOT NULL,
            manifest_envelope_id TEXT,          -- NULL only while a local upload is in progress
            attachment_id TEXT NOT NULL,        -- chosen by the sender; not unique, not a lookup key
            author_peer_id TEXT NOT NULL,       -- MLS-authenticated sender; '' while uploading
            meta_sealed BLOB NOT NULL,          -- manifest JSON, including file_key; empty while uploading
            size INTEGER NOT NULL,
            chunk_size INTEGER NOT NULL,
            chunk_count INTEGER NOT NULL,
            state TEXT NOT NULL,                -- attachments::TransferState
            purpose TEXT NOT NULL,              -- attachments::Purpose
            updated_at INTEGER NOT NULL,
            UNIQUE (circle_id, manifest_envelope_id),
            FOREIGN KEY(circle_id) REFERENCES circles(circle_id) ON DELETE CASCADE
        );

        -- The rows present are the resume state: a missing index is a missing chunk.
        CREATE TABLE IF NOT EXISTS circle_attachment_chunks (
            local_id INTEGER NOT NULL,
            chunk_index INTEGER NOT NULL,
            data BLOB NOT NULL,                 -- encrypted chunk, sealed again at rest
            PRIMARY KEY (local_id, chunk_index),
            FOREIGN KEY(local_id) REFERENCES circle_attachments(local_id) ON DELETE CASCADE
        );

        -- Which neighbours want a file this node holds or fetches only for them (purpose 'relay')
        CREATE TABLE IF NOT EXISTS circle_attachment_relay_wants (
            local_id INTEGER NOT NULL,
            peer_id TEXT NOT NULL,
            hops_left INTEGER NOT NULL,         -- as received; one less is passed on
            last_wanted_at INTEGER NOT NULL,
            PRIMARY KEY (local_id, peer_id),
            FOREIGN KEY(local_id) REFERENCES circle_attachments(local_id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(pool)
    .await?;

    let _ = sqlx::query("ALTER TABLE circle_members ADD COLUMN verified BOOLEAN NOT NULL DEFAULT 0")
        .execute(pool)
        .await;

    Ok(())
}

#[derive(Serialize, Deserialize, Default)]
struct SerializableMlsStore {
    values: HashMap<String, String>,
}

/// Custom OpenMLS Provider wrapping RustCrypto + Vault-encrypted persistent MemoryStorage.
pub struct HearthMlsProvider {
    crypto: RustCrypto,
    storage: MemoryStorage,
    persistence_path: Option<PathBuf>,
    vault: Option<Arc<Vault>>,
}

impl HearthMlsProvider {
    pub fn open(persistence_path: Option<PathBuf>, vault: Option<Arc<Vault>>) -> Result<Self, String> {
        let storage = MemoryStorage::default();
        if let Some(ref path) = persistence_path {
            if path.exists() {
                let raw = match vault {
                    Some(ref v) => v.read_secret_file(path)?,
                    None => std::fs::read(path)
                        .map_err(|e| format!("failed to read MLS store: {e}"))?,
                };
                let ser: SerializableMlsStore = serde_json::from_slice(&raw)
                    .map_err(|e| format!("failed to decode MLS store JSON: {e}"))?;
                let mut map = storage.values.write().unwrap();
                for (k, v) in ser.values {
                    let kb = BASE64_STANDARD
                        .decode(&k)
                        .map_err(|_| "corrupt base64 key in MLS store")?;
                    let vb = BASE64_STANDARD
                        .decode(&v)
                        .map_err(|_| "corrupt base64 value in MLS store")?;
                    map.insert(kb, vb);
                }
            }
        }
        Ok(Self {
            crypto: RustCrypto::default(),
            storage,
            persistence_path,
            vault,
        })
    }

    pub fn persist(&self) -> Result<(), String> {
        let Some(ref path) = self.persistence_path else {
            return Ok(());
        };
        let mut ser = SerializableMlsStore::default();
        for (k, v) in &*self.storage.values.read().unwrap() {
            ser.values
                .insert(BASE64_STANDARD.encode(k), BASE64_STANDARD.encode(v));
        }
        let json = serde_json::to_vec(&ser).map_err(|e| format!("serialize MLS store: {e}"))?;
        match self.vault {
            Some(ref v) => v.write_secret_file(path, &json)?,
            None => {
                let tmp_path = path.with_extension("json.tmp");
                std::fs::write(&tmp_path, &json)
                    .map_err(|e| format!("failed to write temp MLS store: {e}"))?;
                if path.exists() {
                    let _ = std::fs::remove_file(path);
                }
                std::fs::rename(&tmp_path, path)
                    .map_err(|e| format!("failed to commit MLS store: {e}"))?;
            }
        }
        Ok(())
    }
}

impl OpenMlsProvider for HearthMlsProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Identity payload embedded inside every MLS BasicCredential leaf node,
/// cryptographically binding MLS membership to Hearth's Ed25519 PeerId & .onion.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PeerCredentialIdentity {
    pub peer_id: String,
    pub onion_address: String,
    pub ed25519_pk: String,
}

impl PeerCredentialIdentity {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_onion_address(&self.onion_address)
            || self.onion_address != self.onion_address.to_ascii_lowercase()
        {
            return Err("invalid onion address in MLS credential".into());
        }
        let pk_bytes = decode_hex_32(&self.ed25519_pk).ok_or("invalid ed25519 pk in credential")?;
        let expected_id = derive_peer_id(&pk_bytes);
        if self.peer_id != expected_id {
            return Err("peer_id does not match ed25519_pk in MLS credential".into());
        }
        Ok(())
    }
}

/// Out-of-band single-use signed MemberVouch invite (`hearth://circle-invite/v1/...`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CircleInvite {
    pub circle_id: String,
    pub circle_name: String,
    pub trust_policy: String,
    pub inviter_peer_id: String,
    pub inviter_onion: String,
    pub inviter_signing_pk: String,
    pub invite_secret: String,
    #[serde(default)]
    pub tor_client_auth_sk_hex: Option<String>,
    pub expires_at: i64,
    pub signature: String,
}

impl CircleInvite {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(INVITE_SIG_DOMAIN);
        push_len_prefixed(&mut buf, self.circle_id.as_bytes());
        push_len_prefixed(&mut buf, self.circle_name.as_bytes());
        push_len_prefixed(&mut buf, self.trust_policy.as_bytes());
        push_len_prefixed(&mut buf, self.inviter_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.inviter_onion.as_bytes());
        push_len_prefixed(&mut buf, self.inviter_signing_pk.as_bytes());
        push_len_prefixed(&mut buf, self.invite_secret.as_bytes());
        match self.tor_client_auth_sk_hex.as_deref() {
            Some(sk) => {
                buf.push(1);
                push_len_prefixed(&mut buf, sk.as_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.expires_at.to_be_bytes());
        buf
    }

    pub fn sign(mut self, signing_key: &SigningKey) -> Self {
        let sig = signing_key.sign(&self.canonical_bytes()).to_bytes();
        self.signature = hex::encode(sig);
        self
    }

    pub fn verify(&self, now_unix: i64) -> Result<VerifyingKey, String> {
        if now_unix > self.expires_at {
            return Err("invite has expired".into());
        }
        if !is_valid_onion_address(&self.inviter_onion)
            || self.inviter_onion != self.inviter_onion.to_ascii_lowercase()
        {
            return Err("invalid inviter onion address".into());
        }
        if decode_hex_32(&self.circle_id).is_none() {
            return Err("invalid circle_id".into());
        }
        if decode_hex_32(&self.invite_secret).is_none() {
            return Err("invalid invite_secret".into());
        }
        let pk_bytes = decode_hex_32(&self.inviter_signing_pk).ok_or("invalid inviter signing pk")?;
        if self.inviter_peer_id != derive_peer_id(&pk_bytes) {
            return Err("inviter_peer_id mismatch".into());
        }
        let vk = parse_verifying_key(&self.inviter_signing_pk).map_err(|e| e.to_string())?;
        let sig_bytes = decode_hex_64(&self.signature).ok_or("invalid invite signature hex")?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&self.canonical_bytes(), &sig)
            .map_err(|_| "invite signature verification failed".to_string())?;
        Ok(vk)
    }

    pub fn encode_uri(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!(
            "{}{}",
            INVITE_URI_PREFIX,
            BASE64_URL_SAFE_NO_PAD.encode(json)
        ))
    }

    pub fn decode_uri(uri: &str) -> Result<Self, String> {
        let trimmed = uri.trim();
        let encoded = trimmed
            .strip_prefix(INVITE_URI_PREFIX)
            .ok_or("invite URI must start with hearth://circle-invite/v1/")?;
        let bytes = BASE64_URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "invalid base64url in invite URI")?;
        serde_json::from_slice(&bytes).map_err(|_| "invalid invite JSON payload".into())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CircleJoinRequest {
    pub circle_id: String,
    pub invite_secret: String,
    pub invitee_peer_id: String,
    pub invitee_onion: String,
    pub invitee_display_name: String,
    pub invitee_signing_pk: String,
    pub mls_key_package_b64: String,
    pub signature: String,
}

impl CircleJoinRequest {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(JOIN_REQ_SIG_DOMAIN);
        push_len_prefixed(&mut buf, self.circle_id.as_bytes());
        push_len_prefixed(&mut buf, self.invite_secret.as_bytes());
        push_len_prefixed(&mut buf, self.invitee_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.invitee_onion.as_bytes());
        push_len_prefixed(&mut buf, self.invitee_display_name.as_bytes());
        push_len_prefixed(&mut buf, self.invitee_signing_pk.as_bytes());
        push_len_prefixed(&mut buf, self.mls_key_package_b64.as_bytes());
        buf
    }

    pub fn sign(mut self, signing_key: &SigningKey) -> Self {
        let sig = signing_key.sign(&self.canonical_bytes()).to_bytes();
        self.signature = hex::encode(sig);
        self
    }

    pub fn verify(&self) -> Result<VerifyingKey, String> {
        if !is_valid_onion_address(&self.invitee_onion)
            || self.invitee_onion != self.invitee_onion.to_ascii_lowercase()
        {
            return Err("invalid invitee onion address".into());
        }
        if self.invitee_display_name.trim().is_empty() {
            return Err("display name cannot be empty".into());
        }
        let pk_bytes = decode_hex_32(&self.invitee_signing_pk).ok_or("invalid invitee pk")?;
        if self.invitee_peer_id != derive_peer_id(&pk_bytes) {
            return Err("invitee peer_id mismatch".into());
        }
        let vk = parse_verifying_key(&self.invitee_signing_pk).map_err(|e| e.to_string())?;
        let sig_bytes = decode_hex_64(&self.signature).ok_or("invalid join request signature hex")?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&self.canonical_bytes(), &sig)
            .map_err(|_| "join request signature verification failed".to_string())?;
        Ok(vk)
    }
}

#[derive(FromRow, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CircleMemberInfo {
    pub circle_id: String,
    pub peer_id: String,
    pub onion_address: String,
    pub display_name: String,
    pub signing_public_key: String,
    pub role: String,
    pub vouched_by: String,
    pub joined_epoch: i64,
    pub status: String,
    #[sqlx(default)]
    pub verified: bool,
}

#[derive(FromRow, Serialize, Deserialize, Clone, Debug)]
pub struct CircleSummary {
    pub circle_id: String,
    pub name: String,
    pub trust_policy: String,
    pub ciphersuite: String,
    pub current_epoch: i64,
}

#[derive(FromRow, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CircleMessageRecord {
    pub envelope_id: String,
    pub circle_id: String,
    pub author_peer_id: String,
    pub author_name: String,
    pub content: String,
    pub client_timestamp: String,
    pub epoch: i64,
    pub shareable: bool,
    /// Typed payload the message arrived (or was sent) with. In-memory only: it is not stored
    /// in `circle_messages` or serialized to the UI, so it is always `None` on rows read back
    /// from the database. A feature that needs its payload later must persist it itself, as
    /// attachments do. May hold secrets (an attachment's `file_key`), so do not log it.
    #[serde(skip)]
    #[sqlx(skip)]
    pub payload: Option<Box<InnerPayload>>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CircleEnvelopeWire {
    pub envelope_id: String,
    pub circle_id: String,
    pub epoch: u64,
    pub kind: String, // "commit" | "app_message"
    pub parents: Vec<String>,
    pub mls_ciphertext_b64: String,
    pub padded_bucket: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CircleJoinResponse {
    pub circle_id: String,
    pub circle_name: String,
    pub trust_policy: String,
    pub vouched_by_peer_id: String,
    pub inviter_onion: String,
    pub inviter_signing_pk: String,
    pub mls_welcome_b64: String,
    pub commit_envelope: CircleEnvelopeWire,
    pub joined_epoch: u64,
    pub members: Vec<CircleMemberInfo>,
    pub signature: String,
}

impl CircleJoinResponse {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(JOIN_RESP_SIG_DOMAIN);
        push_len_prefixed(&mut buf, self.circle_id.as_bytes());
        push_len_prefixed(&mut buf, self.circle_name.as_bytes());
        push_len_prefixed(&mut buf, self.trust_policy.as_bytes());
        push_len_prefixed(&mut buf, self.vouched_by_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.inviter_onion.as_bytes());
        push_len_prefixed(&mut buf, self.inviter_signing_pk.as_bytes());
        push_len_prefixed(&mut buf, self.mls_welcome_b64.as_bytes());
        push_len_prefixed(&mut buf, self.commit_envelope.envelope_id.as_bytes());
        buf.extend_from_slice(&self.joined_epoch.to_be_bytes());
        buf
    }

    pub fn sign(mut self, signing_key: &SigningKey) -> Self {
        let sig = signing_key.sign(&self.canonical_bytes()).to_bytes();
        self.signature = hex::encode(sig);
        self
    }

    pub fn verify(&self, expected_inviter_pk: &str) -> Result<(), String> {
        if self.inviter_signing_pk != expected_inviter_pk {
            return Err("join response inviter key does not match invite".into());
        }
        let vk = parse_verifying_key(&self.inviter_signing_pk).map_err(|e| e.to_string())?;
        let sig_bytes = decode_hex_64(&self.signature).ok_or("invalid join response signature")?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&self.canonical_bytes(), &sig)
            .map_err(|_| "join response signature verification failed".to_string())
    }
}

/// Optional typed extension of a Circle message: `{"type": "...", "body": ...}`.
///
/// It travels inside the MLS ciphertext, so the outer `CircleEnvelopeWire.kind` stays
/// `"app_message"` and relays cannot tell which feature a message belongs to.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InnerPayload {
    #[serde(rename = "type")]
    pub payload_type: String,
    #[serde(default)]
    pub body: serde_json::Value,
}

impl InnerPayload {
    pub fn new<T: Serialize>(payload_type: &str, body: &T) -> Result<Self, String> {
        if payload_type.is_empty() {
            return Err("payload type cannot be empty".into());
        }
        Ok(Self {
            payload_type: payload_type.to_string(),
            body: serde_json::to_value(body).map_err(|e| format!("serialize payload: {e}"))?,
        })
    }

    /// Decode the body as `T` if this payload is of type `expected_type`.
    /// `Ok(None)` means a different type; `Err` means the right type with an invalid body.
    pub fn body_as<T: serde::de::DeserializeOwned>(
        &self,
        expected_type: &str,
    ) -> Result<Option<T>, String> {
        if self.payload_type != expected_type {
            return Ok(None);
        }
        T::deserialize(&self.body)
            .map(Some)
            .map_err(|e| format!("invalid {expected_type} payload: {e}"))
    }
}

/// Encrypted payload inside MLS ApplicationMessage. Decode with [`CircleInnerMessage::decode`].
#[derive(Serialize, Deserialize, Clone, Debug)]
struct CircleInnerMessage {
    author_peer_id: String,
    author_name: String,
    /// Always readable text: the whole message, or the fallback shown by nodes that do not
    /// understand `payload`.
    content: String,
    client_timestamp: String,
    shareable: bool,
    /// Omitted when absent, so plain text messages keep their original encoding.
    /// Skipped by the derived `Deserialize`; `decode` fills it in.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    payload: Option<InnerPayload>,
}

impl CircleInnerMessage {
    /// Decode in two steps so that no `payload` value can make the message itself fail.
    ///
    /// By the time this runs, MLS has already consumed the message key, so an error here loses
    /// the message for good and leaves the envelope unrecorded, to be re-sent on every sync.
    /// A malformed payload is therefore dropped, leaving `content` as the fallback.
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        #[derive(Deserialize)]
        struct PayloadField {
            payload: InnerPayload,
        }

        let mut inner: Self = serde_json::from_slice(bytes)?;
        inner.payload = serde_json::from_slice::<PayloadField>(bytes)
            .ok()
            .map(|field| field.payload)
            .filter(|payload| !payload.payload_type.is_empty());
        Ok(inner)
    }
}

impl CircleInnerMessage {
    fn into_record(self, envelope_id: &str, circle_id: &str, epoch: u64) -> CircleMessageRecord {
        CircleMessageRecord {
            envelope_id: envelope_id.to_string(),
            circle_id: circle_id.to_string(),
            author_peer_id: self.author_peer_id,
            author_name: self.author_name,
            content: self.content,
            client_timestamp: self.client_timestamp,
            epoch: epoch as i64,
            shareable: self.shareable,
            payload: self.payload.map(Box::new),
        }
    }
}

/// A padded, MLS-encrypted inner message that is not stored yet.
struct EncryptedInner {
    epoch: u64,
    parents: Vec<String>,
    mls_bytes: Vec<u8>,
    padded_bucket: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProcessedEnvelopeOutcome {
    CommitMerged { new_epoch: u64 },
    MessageStored(CircleMessageRecord),
    OwnMessageSkipped,
    DuplicateSkipped,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CircleBatchSyncRequest {
    pub circle_id: String,
    pub sender_peer_id: String,
    pub known_envelope_ids: Vec<String>,
    pub envelopes: Vec<CircleEnvelopeWire>,
    #[serde(default)]
    pub cover_padding: Option<String>,
    pub signature: String,
}

impl CircleBatchSyncRequest {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"hearth-circle-batch-sync-v1\0");
        push_len_prefixed(&mut buf, self.circle_id.as_bytes());
        push_len_prefixed(&mut buf, self.sender_peer_id.as_bytes());
        buf.extend_from_slice(&(self.known_envelope_ids.len() as u32).to_be_bytes());
        for id in &self.known_envelope_ids {
            push_len_prefixed(&mut buf, id.as_bytes());
        }
        buf.extend_from_slice(&(self.envelopes.len() as u32).to_be_bytes());
        for env in &self.envelopes {
            push_len_prefixed(&mut buf, env.envelope_id.as_bytes());
        }
        match self.cover_padding.as_deref() {
            Some(pad) => {
                buf.push(1);
                push_len_prefixed(&mut buf, pad.as_bytes());
            }
            None => buf.push(0),
        }
        buf
    }

    pub fn sign(mut self, signing_key: &SigningKey) -> Self {
        let sig = signing_key.sign(&self.canonical_bytes()).to_bytes();
        self.signature = hex::encode(sig);
        self
    }

    pub fn verify(&self, expected_signing_pk_hex: &str) -> Result<(), String> {
        let vk = parse_verifying_key(expected_signing_pk_hex).map_err(|e| e.to_string())?;
        let sig_bytes = decode_hex_64(&self.signature).ok_or("invalid batch sync signature")?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&self.canonical_bytes(), &sig)
            .map_err(|_| "batch sync signature verification failed".to_string())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CircleBatchSyncResponse {
    pub circle_id: String,
    pub envelopes: Vec<CircleEnvelopeWire>,
}

/// Core Multi-Circle Hybrid Post-Quantum MLS Engine.
pub struct CircleEngine {
    provider: HearthMlsProvider,
    vault: Option<Arc<Vault>>,
    onion_address: String,
    ed25519_signing_key: SigningKey,
    peer_id: String,
    mls_signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
}

impl CircleEngine {
    pub fn new(
        onion_address: String,
        ed25519_signing_key: SigningKey,
        mls_store_path: Option<PathBuf>,
        vault: Option<Arc<Vault>>,
    ) -> Result<Self, String> {
        let onion_address = onion_address.trim().to_ascii_lowercase();
        let ed25519_pk_bytes = ed25519_signing_key.verifying_key().to_bytes();
        let peer_id = derive_peer_id(&ed25519_pk_bytes);

        let provider = HearthMlsProvider::open(mls_store_path, vault.clone())?;

        // Load or create our persistent ML-DSA-44 MLS signature keypair
        let scheme = CIRCLE_CIPHERSUITE.signature_algorithm();
        let mls_signer = Self::load_or_create_mls_signer(&provider, scheme)?;

        let cred_identity = PeerCredentialIdentity {
            peer_id: peer_id.clone(),
            onion_address: onion_address.clone(),
            ed25519_pk: hex::encode(ed25519_pk_bytes),
        };
        let cred_bytes = serde_json::to_vec(&cred_identity).map_err(|e| e.to_string())?;
        let credential = BasicCredential::new(cred_bytes);
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: mls_signer.public().into(),
        };

        Ok(Self {
            provider,
            vault,
            onion_address,
            ed25519_signing_key,
            peer_id,
            mls_signer,
            credential_with_key,
        })
    }

    fn seal_message_for_db(&self, plaintext: &str, envelope_id: &str) -> Result<String, String> {
        match self.vault {
            Some(ref v) => v.seal_db_text(plaintext, envelope_id.as_bytes()),
            None => Ok(plaintext.to_string()),
        }
    }

    fn open_message_from_db(&self, stored: &str, envelope_id: &str) -> Result<String, String> {
        match self.vault {
            Some(ref v) => v.open_db_text(stored, envelope_id.as_bytes()),
            None => {
                if Vault::is_sealed_db_field(stored) {
                    Err("encrypted db message requires HEARTH_PASSPHRASE".into())
                } else {
                    Ok(stored.to_string())
                }
            }
        }
    }

    /// Derive blinded, epoch-bound Lantern relay credentials `(circle_tag_hex, auth_token_hex)`
    /// via RFC 9420 MLS `export_secret`. Only active members in the current epoch can compute
    /// these values; the Lantern never learns the real `circle_id` or any plaintext.
    pub fn export_lantern_credentials(&self, circle_id: &str) -> Result<(String, String), String> {
        let group = self.load_group(circle_id)?;
        let tag_bytes = group
            .export_secret(self.provider.crypto(), "hearth-lantern-tag-v1", &[], 32)
            .map_err(|e| format!("MLS export_secret(tag) failed: {e:?}"))?;
        let token_bytes = group
            .export_secret(self.provider.crypto(), "hearth-lantern-auth-v1", &[], 32)
            .map_err(|e| format!("MLS export_secret(auth) failed: {e:?}"))?;
        Ok((hex::encode(tag_bytes), hex::encode(token_bytes)))
    }

    /// Create a signed cross-Circle **Vouched Introduction** (`hearth://bridge-intro/v1/...`)
    /// vouching for a member from one Circle to another without leaking Circle membership.
    pub async fn create_vouched_introduction(
        &self,
        pool: &SqlitePool,
        source_circle_id: &str,
        introduced_peer_id: &str,
        note: &str,
        ttl_secs: i64,
    ) -> Result<(VouchedIntroduction, String), String> {
        let circle: CircleSummary = sqlx::query_as(
            "SELECT circle_id, name, trust_policy, ciphersuite, current_epoch FROM circles WHERE circle_id = ?",
        )
        .bind(source_circle_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?
        .ok_or("source circle not found")?;

        let member: CircleMemberInfo = sqlx::query_as(
            "SELECT circle_id, peer_id, onion_address, display_name, signing_public_key, role, vouched_by, joined_epoch, status, verified FROM circle_members WHERE circle_id = ? AND peer_id = ? AND status = 'active'",
        )
        .bind(source_circle_id)
        .bind(introduced_peer_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?
        .ok_or("introduced peer is not an active member of source circle")?;

        let now = chrono::Utc::now().timestamp();
        let intro = VouchedIntroduction {
            introduced_peer_id: member.peer_id,
            introduced_onion: member.onion_address,
            introduced_signing_pk: member.signing_public_key,
            introduced_display_name: member.display_name,
            source_circle_label: circle.name,
            note: note.trim().to_string(),
            vouched_by_peer_id: self.peer_id.clone(),
            vouched_by_signing_pk: hex::encode(self.ed25519_signing_key.verifying_key().to_bytes()),
            expires_at: now + ttl_secs.max(60),
            signature: String::new(),
        }
        .sign(&self.ed25519_signing_key);

        let uri = intro.encode_uri()?;
        Ok((intro, uri))
    }

    /// Consent-gated cross-Circle post (`BridgeShare`): forwards a `shareable = true` message
    /// from `source_circle_id` into `target_circle_id` with a signed attestation.
    pub async fn bridge_share_message(
        &mut self,
        pool: &SqlitePool,
        source_circle_id: &str,
        source_envelope_id: &str,
        target_circle_id: &str,
        bridger_name: &str,
        include_author: bool,
    ) -> Result<(CircleEnvelopeWire, CircleMessageRecord, BridgeShareAttestation), String> {
        if source_circle_id == target_circle_id {
            return Err("source and target circles must differ".into());
        }

        let source_circle: CircleSummary = sqlx::query_as(
            "SELECT circle_id, name, trust_policy, ciphersuite, current_epoch FROM circles WHERE circle_id = ?",
        )
        .bind(source_circle_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?
        .ok_or("source circle not found")?;

        let mut source_msg: CircleMessageRecord = sqlx::query_as(
            "SELECT envelope_id, circle_id, author_peer_id, author_name, content, client_timestamp, epoch, shareable FROM circle_messages WHERE circle_id = ? AND envelope_id = ?",
        )
        .bind(source_circle_id)
        .bind(source_envelope_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?
        .ok_or("source message not found")?;

        if !source_msg.shareable {
            return Err("source message was not marked shareable by its author".into());
        }
        source_msg.content = self.open_message_from_db(&source_msg.content, &source_msg.envelope_id)?;

        let attestation = BridgeShareAttestation {
            source_circle_label: source_circle.name,
            source_envelope_id: source_msg.envelope_id,
            original_author_name: include_author.then_some(source_msg.author_name),
            original_author_peer_id: include_author.then_some(source_msg.author_peer_id),
            bridged_by_peer_id: self.peer_id.clone(),
            bridged_by_name: bridger_name.trim().to_string(),
            content: source_msg.content,
            bridged_at: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            signature: String::new(),
        }
        .sign(&self.ed25519_signing_key);

        let display_text = attestation.format_display();
        let (env, record) = self
            .send_message(pool, target_circle_id, bridger_name, &display_text, true)
            .await?;

        Ok((env, record, attestation))
    }

    fn load_or_create_mls_signer(
        provider: &HearthMlsProvider,
        scheme: SignatureScheme,
    ) -> Result<SignatureKeyPair, String> {
        let stored_pk: Option<Vec<u8>> = provider
            .storage()
            .values
            .read()
            .unwrap()
            .get(MLS_SIGNER_PUB_KEY_ID)
            .cloned();

        if let Some(pk) = stored_pk {
            if let Some(kp) = SignatureKeyPair::read(provider.storage(), &pk, scheme) {
                return Ok(kp);
            }
        }

        let kp = SignatureKeyPair::new(scheme)
            .map_err(|e| format!("failed to generate ML-DSA-44 keypair: {e:?}"))?;
        kp.store(provider.storage())
            .map_err(|e| format!("failed to store ML-DSA-44 keypair: {e:?}"))?;
        provider
            .storage()
            .values
            .write()
            .unwrap()
            .insert(MLS_SIGNER_PUB_KEY_ID.to_vec(), kp.public().to_vec());
        provider.persist()?;
        Ok(kp)
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Sign a transfer message with this node's identity key.
    pub fn sign<T: SignedMessage>(&self, message: T) -> T {
        message.sign(&self.ed25519_signing_key)
    }

    /// Identities of the members in the Circle's current MLS epoch, this node included. Unlike
    /// `circle_members`, this reflects additions and evictions made by any member (M2). Empty if
    /// this node was itself evicted.
    pub fn current_members(&self, circle_id: &str) -> Result<Vec<PeerCredentialIdentity>, String> {
        let group = self.load_group(circle_id)?;
        if !group.is_active() {
            return Ok(Vec::new());
        }
        Ok(group
            .members()
            .filter_map(|member| Self::extract_member_identity(&member.credential).ok())
            .collect())
    }

    fn circle_capabilities() -> Capabilities {
        Capabilities::new(None, Some(&[CIRCLE_CIPHERSUITE]), None, None, None)
    }

    fn group_id_from_hex(circle_id: &str) -> Result<GroupId, String> {
        let bytes = decode_hex_32(circle_id).ok_or("invalid circle_id hex")?;
        Ok(GroupId::from_slice(&bytes))
    }

    fn load_group(&self, circle_id: &str) -> Result<MlsGroup, String> {
        let gid = Self::group_id_from_hex(circle_id)?;
        MlsGroup::load(self.provider.storage(), &gid)
            .map_err(|e| format!("storage error loading MLS group: {e:?}"))?
            .ok_or_else(|| format!("circle MLS group not found: {circle_id}"))
    }

    fn extract_member_identity(credential: &Credential) -> Result<PeerCredentialIdentity, String> {
        let basic = BasicCredential::try_from(credential.clone())
            .map_err(|_| "unsupported non-basic MLS credential")?;
        let ident: PeerCredentialIdentity = serde_json::from_slice(basic.identity())
            .map_err(|_| "malformed peer identity in MLS credential")?;
        ident.validate()?;
        Ok(ident)
    }

    /// Create a brand-new Circle using Hybrid Post-Quantum MLS (`ML-KEM-768 + X25519` + `ML-DSA-44`)
    /// with default `member_vouch` admission policy.
    pub async fn create_circle(
        &mut self,
        pool: &SqlitePool,
        name: &str,
        creator_display_name: &str,
    ) -> Result<CircleSummary, String> {
        let name = name.trim();
        let display_name = creator_display_name.trim();
        if name.is_empty() {
            return Err("circle name cannot be empty".into());
        }
        if display_name.is_empty() {
            return Err("display name cannot be empty".into());
        }

        let mut circle_id_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut circle_id_bytes);
        let circle_id = hex::encode(circle_id_bytes);
        let group_id = GroupId::from_slice(&circle_id_bytes);

        let create_config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIRCLE_CIPHERSUITE)
            .capabilities(Self::circle_capabilities())
            .use_ratchet_tree_extension(true)
            .build();

        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.mls_signer,
            &create_config,
            group_id,
            self.credential_with_key.clone(),
        )
        .map_err(|e| format!("failed to create MLS group: {e:?}"))?;

        let epoch = group.epoch().as_u64() as i64;
        self.provider.persist()?;

        let cs_name = format!("{:?}", CIRCLE_CIPHERSUITE);
        sqlx::query(
            "INSERT INTO circles (circle_id, name, trust_policy, ciphersuite, current_epoch) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&circle_id)
        .bind(name)
        .bind(DEFAULT_TRUST_POLICY)
        .bind(&cs_name)
        .bind(epoch)
        .execute(pool)
        .await
        .map_err(|e| format!("db insert circle failed: {e}"))?;

        sqlx::query(
            "INSERT INTO circle_members (circle_id, peer_id, onion_address, display_name, signing_public_key, role, vouched_by, joined_epoch, status) VALUES (?, ?, ?, ?, ?, 'steward', ?, ?, 'active')",
        )
        .bind(&circle_id)
        .bind(&self.peer_id)
        .bind(&self.onion_address)
        .bind(display_name)
        .bind(hex::encode(self.ed25519_signing_key.verifying_key().to_bytes()))
        .bind(&self.peer_id)
        .bind(epoch)
        .execute(pool)
        .await
        .map_err(|e| format!("db insert creator member failed: {e}"))?;

        Ok(CircleSummary {
            circle_id,
            name: name.to_string(),
            trust_policy: DEFAULT_TRUST_POLICY.to_string(),
            ciphersuite: cs_name,
            current_epoch: epoch,
        })
    }

    /// Issue a single-use, time-bounded, signed `MemberVouch` invite for a Circle,
    /// optionally embedding a Tor v3 Client Auth secret key for restricted discovery.
    pub async fn create_invite(
        &self,
        pool: &SqlitePool,
        circle_id: &str,
        ttl_secs: i64,
        tor_client_auth_sk_hex: Option<String>,
    ) -> Result<(CircleInvite, String), String> {
        let circle: CircleSummary =
            sqlx::query_as("SELECT circle_id, name, trust_policy, ciphersuite, current_epoch FROM circles WHERE circle_id = ?")
                .bind(circle_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| format!("db error: {e}"))?
                .ok_or("circle not found")?;

        let me: CircleMemberInfo = sqlx::query_as(
            "SELECT * FROM circle_members WHERE circle_id = ? AND peer_id = ? AND status = 'active'",
        )
        .bind(circle_id)
        .bind(&self.peer_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?
        .ok_or("you are not an active member of this circle")?;

        if circle.trust_policy == "steward_only" && me.role != "steward" {
            return Err("only stewards may issue invites for this circle".into());
        }

        let mut secret_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
        let invite_secret = hex::encode(secret_bytes);
        let invite_id = derive_invite_id(&invite_secret);
        let now = chrono::Utc::now().timestamp();
        let expires_at = now + ttl_secs.max(60);

        sqlx::query(
            "INSERT INTO circle_invites (invite_id, circle_id, vouched_by, expires_at) VALUES (?, ?, ?, ?)",
        )
        .bind(&invite_id)
        .bind(circle_id)
        .bind(&self.peer_id)
        .bind(expires_at)
        .execute(pool)
        .await
        .map_err(|e| format!("db insert invite failed: {e}"))?;

        let invite = CircleInvite {
            circle_id: circle.circle_id,
            circle_name: circle.name,
            trust_policy: circle.trust_policy,
            inviter_peer_id: self.peer_id.clone(),
            inviter_onion: self.onion_address.clone(),
            inviter_signing_pk: hex::encode(self.ed25519_signing_key.verifying_key().to_bytes()),
            invite_secret,
            tor_client_auth_sk_hex,
            expires_at,
            signature: String::new(),
        }
        .sign(&self.ed25519_signing_key);

        let uri = invite.encode_uri()?;
        Ok((invite, uri))
    }

    pub fn sign_batch_sync_request(
        &self,
        circle_id: &str,
        known_envelope_ids: Vec<String>,
        envelopes: Vec<CircleEnvelopeWire>,
        include_cover_padding: bool,
    ) -> CircleBatchSyncRequest {
        // When no new real envelopes are being sent and cover traffic is active, attach
        // random 1 KiB fixed-bucket cover padding so idle sync ticks match active traffic size.
        let cover_padding = if include_cover_padding && envelopes.is_empty() {
            let mut pad = vec![0u8; 768];
            rand::rngs::OsRng.fill_bytes(&mut pad);
            Some(BASE64_STANDARD.encode(pad))
        } else {
            None
        };

        CircleBatchSyncRequest {
            circle_id: circle_id.to_string(),
            sender_peer_id: self.peer_id.clone(),
            known_envelope_ids,
            envelopes,
            cover_padding,
            signature: String::new(),
        }
        .sign(&self.ed25519_signing_key)
    }

    /// Compute the symmetric 60-digit Safety Number and scannable SVG QR data URI
    /// between this node and a Circle member for out-of-band in-person verification.
    pub async fn member_safety_number(
        &self,
        pool: &SqlitePool,
        circle_id: &str,
        target_peer_id: &str,
    ) -> Result<(String, String, bool), String> {
        let member: CircleMemberInfo = sqlx::query_as(
            "SELECT circle_id, peer_id, onion_address, display_name, signing_public_key, role, vouched_by, joined_epoch, status, verified FROM circle_members WHERE circle_id = ? AND peer_id = ?",
        )
        .bind(circle_id)
        .bind(target_peer_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?
        .ok_or("member not found in circle")?;

        let my_pk = hex::encode(self.ed25519_signing_key.verifying_key().to_bytes());
        let (number, qr_svg) =
            safety_number_with_qr(&self.peer_id, &my_pk, &member.peer_id, &member.signing_public_key)?;
        Ok((number, qr_svg, member.verified))
    }

    pub async fn set_member_verified(
        pool: &SqlitePool,
        circle_id: &str,
        target_peer_id: &str,
        verified: bool,
    ) -> Result<(), String> {
        sqlx::query(
            "UPDATE circle_members SET verified = ? WHERE circle_id = ? AND peer_id = ?",
        )
        .bind(verified)
        .bind(circle_id)
        .bind(target_peer_id)
        .execute(pool)
        .await
        .map_err(|e| format!("db update verified failed: {e}"))?;
        Ok(())
    }

    /// Authenticate a Circle batch sync request against active Circle members,
    /// apply incoming envelopes, and return envelopes missing from the caller.
    pub async fn handle_batch_sync(
        &mut self,
        pool: &SqlitePool,
        req: &CircleBatchSyncRequest,
    ) -> Result<CircleBatchSyncResponse, String> {
        let member: CircleMemberInfo = sqlx::query_as(
            "SELECT circle_id, peer_id, onion_address, display_name, signing_public_key, role, vouched_by, joined_epoch, status, verified FROM circle_members WHERE circle_id = ? AND peer_id = ? AND status = 'active'",
        )
        .bind(&req.circle_id)
        .bind(&req.sender_peer_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?
        .ok_or("caller is not an active member of this circle")?;

        req.verify(&member.signing_public_key)?;

        for env in &req.envelopes {
            if env.circle_id == req.circle_id {
                let _ = self.process_envelope(pool, env).await;
            }
        }

        let known: std::collections::HashSet<&str> =
            req.known_envelope_ids.iter().map(String::as_str).collect();
        let all_local = Self::list_envelopes(pool, &req.circle_id).await?;
        let missing: Vec<CircleEnvelopeWire> = all_local
            .into_iter()
            .filter(|e| !known.contains(e.envelope_id.as_str()))
            .collect();

        Ok(CircleBatchSyncResponse {
            circle_id: req.circle_id.clone(),
            envelopes: missing,
        })
    }

    /// Invitee side: validate an out-of-band `MemberVouch` invite, generate a fresh
    /// hybrid PQ MLS KeyPackage, and build a signed `CircleJoinRequest`.
    pub fn build_join_request(
        &mut self,
        invite: &CircleInvite,
        display_name: &str,
    ) -> Result<CircleJoinRequest, String> {
        let now = chrono::Utc::now().timestamp();
        invite.verify(now)?;

        let display_name = display_name.trim();
        if display_name.is_empty() {
            return Err("display name cannot be empty".into());
        }

        let key_package_bundle = KeyPackage::builder()
            .leaf_node_capabilities(Self::circle_capabilities())
            .build(
                CIRCLE_CIPHERSUITE,
                &self.provider,
                &self.mls_signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| format!("failed to build MLS KeyPackage: {e:?}"))?;

        self.provider.persist()?;

        let kp_bytes = key_package_bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| format!("failed to serialize KeyPackage: {e:?}"))?;

        let req = CircleJoinRequest {
            circle_id: invite.circle_id.clone(),
            invite_secret: invite.invite_secret.clone(),
            invitee_peer_id: self.peer_id.clone(),
            invitee_onion: self.onion_address.clone(),
            invitee_display_name: display_name.to_string(),
            invitee_signing_pk: hex::encode(self.ed25519_signing_key.verifying_key().to_bytes()),
            mls_key_package_b64: BASE64_STANDARD.encode(kp_bytes),
            signature: String::new(),
        }
        .sign(&self.ed25519_signing_key);

        Ok(req)
    }

    /// Inviter side: verify a `CircleJoinRequest` against a single-use unredeemed
    /// `MemberVouch` invite, execute MLS `add_members` (advancing the epoch so the
    /// newcomer ONLY sees messages from this join epoch forward), and return a signed
    /// `CircleJoinResponse` containing the MLS `Welcome` + Commit envelope.
    pub async fn accept_join_request(
        &mut self,
        pool: &SqlitePool,
        req: &CircleJoinRequest,
    ) -> Result<CircleJoinResponse, String> {
        req.verify()?;

        let invite_id = derive_invite_id(&req.invite_secret);
        let now = chrono::Utc::now().timestamp();

        let invite_row: Option<(String, String, i64, Option<String>)> = sqlx::query_as(
            "SELECT circle_id, vouched_by, expires_at, redeemed_by FROM circle_invites WHERE invite_id = ?",
        )
        .bind(&invite_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?;

        let (inv_circle_id, vouched_by, expires_at, redeemed_by) =
            invite_row.ok_or("unknown invite secret")?;

        if inv_circle_id != req.circle_id {
            return Err("invite does not match target circle".into());
        }
        if redeemed_by.is_some() {
            return Err("invite has already been redeemed".into());
        }
        if now > expires_at {
            return Err("invite has expired".into());
        }

        // Parse & validate the invitee's MLS KeyPackage
        let kp_bytes = BASE64_STANDARD
            .decode(&req.mls_key_package_b64)
            .map_err(|_| "invalid base64 in KeyPackage")?;
        let kp_in = KeyPackageIn::tls_deserialize_exact(&kp_bytes)
            .map_err(|e| format!("invalid TLS KeyPackage: {e:?}"))?;
        let key_package = kp_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| format!("KeyPackage validation failed: {e:?}"))?;

        if key_package.ciphersuite() != CIRCLE_CIPHERSUITE {
            return Err("KeyPackage ciphersuite mismatch".into());
        }

        // Ensure the MLS LeafNode credential matches the signed CircleJoinRequest identity
        let kp_ident = Self::extract_member_identity(key_package.leaf_node().credential())?;
        if kp_ident.peer_id != req.invitee_peer_id
            || kp_ident.onion_address != req.invitee_onion
            || kp_ident.ed25519_pk != req.invitee_signing_pk
        {
            return Err("KeyPackage credential does not match signed join request".into());
        }

        let mut group = self.load_group(&req.circle_id)?;
        let parents = self.current_tips(pool, &req.circle_id).await;

        let (commit_msg, welcome_msg, _group_info) = group
            .add_members(&self.provider, &self.mls_signer, &[key_package])
            .map_err(|e| format!("MLS add_members failed: {e:?}"))?;

        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| format!("MLS merge_pending_commit failed: {e:?}"))?;

        let new_epoch = group.epoch().as_u64();
        self.provider.persist()?;

        // Mark single-use invite redeemed
        sqlx::query("UPDATE circle_invites SET redeemed_by = ? WHERE invite_id = ?")
            .bind(&req.invitee_peer_id)
            .bind(&invite_id)
            .execute(pool)
            .await
            .map_err(|e| format!("db mark invite redeemed failed: {e}"))?;

        // Update circle epoch & record vouched member
        sqlx::query("UPDATE circles SET current_epoch = ? WHERE circle_id = ?")
            .bind(new_epoch as i64)
            .bind(&req.circle_id)
            .execute(pool)
            .await
            .map_err(|e| format!("db update epoch failed: {e}"))?;

        sqlx::query(
            "INSERT OR REPLACE INTO circle_members (circle_id, peer_id, onion_address, display_name, signing_public_key, role, vouched_by, joined_epoch, status) VALUES (?, ?, ?, ?, ?, 'member', ?, ?, 'active')",
        )
        .bind(&req.circle_id)
        .bind(&req.invitee_peer_id)
        .bind(&req.invitee_onion)
        .bind(req.invitee_display_name.trim())
        .bind(&req.invitee_signing_pk)
        .bind(&vouched_by)
        .bind(new_epoch as i64)
        .execute(pool)
        .await
        .map_err(|e| format!("db insert member failed: {e}"))?;

        // Persist Commit envelope for existing Circle members to advance to new_epoch
        let commit_bytes = commit_msg
            .tls_serialize_detached()
            .map_err(|e| format!("failed to serialize MLS Commit: {e:?}"))?;
        let commit_env = self
            .store_envelope(pool, &req.circle_id, new_epoch, "commit", parents, &commit_bytes, 0)
            .await?;

        let welcome_bytes = welcome_msg
            .tls_serialize_detached()
            .map_err(|e| format!("failed to serialize MLS Welcome: {e:?}"))?;

        let circle: CircleSummary = sqlx::query_as(
            "SELECT circle_id, name, trust_policy, ciphersuite, current_epoch FROM circles WHERE circle_id = ?",
        )
        .bind(&req.circle_id)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("db error: {e}"))?;

        let members = Self::list_members(pool, &req.circle_id).await?;

        let resp = CircleJoinResponse {
            circle_id: circle.circle_id,
            circle_name: circle.name,
            trust_policy: circle.trust_policy,
            vouched_by_peer_id: vouched_by,
            inviter_onion: self.onion_address.clone(),
            inviter_signing_pk: hex::encode(self.ed25519_signing_key.verifying_key().to_bytes()),
            mls_welcome_b64: BASE64_STANDARD.encode(welcome_bytes),
            commit_envelope: commit_env,
            joined_epoch: new_epoch,
            members,
            signature: String::new(),
        }
        .sign(&self.ed25519_signing_key);

        Ok(resp)
    }

    /// Invitee side: verify the inviter's signed `CircleJoinResponse`, join the hybrid PQ
    /// MLS group via `StagedWelcome` (at `joined_epoch`, with zero access to prior epochs),
    /// and save the Circle + `vouched_by` member directory locally.
    pub async fn complete_join(
        &mut self,
        pool: &SqlitePool,
        invite: &CircleInvite,
        resp: &CircleJoinResponse,
    ) -> Result<CircleSummary, String> {
        resp.verify(&invite.inviter_signing_pk)?;
        if resp.circle_id != invite.circle_id {
            return Err("join response circle_id does not match invite".into());
        }

        let welcome_bytes = BASE64_STANDARD
            .decode(&resp.mls_welcome_b64)
            .map_err(|_| "invalid base64 in MLS Welcome")?;
        let mls_msg_in = MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
            .map_err(|e| format!("invalid TLS MLS Welcome: {e:?}"))?;
        let welcome = match mls_msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err("expected MLS Welcome message".into()),
        };

        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();

        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config, welcome, None)
            .map_err(|e| format!("MLS Welcome staging failed: {e:?}"))?;

        let group = staged
            .into_group(&self.provider)
            .map_err(|e| format!("MLS Welcome into_group failed: {e:?}"))?;

        let actual_epoch = group.epoch().as_u64() as i64;
        self.provider.persist()?;

        let cs_name = format!("{:?}", CIRCLE_CIPHERSUITE);
        // Upsert, not INSERT OR REPLACE: on a re-join, REPLACE deletes the existing row first, and
        // ON DELETE CASCADE then wipes the Circle's envelopes, messages, members, and invites.
        sqlx::query(
            "INSERT INTO circles (circle_id, name, trust_policy, ciphersuite, current_epoch) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(circle_id) DO UPDATE SET
                name = excluded.name,
                trust_policy = excluded.trust_policy,
                ciphersuite = excluded.ciphersuite,
                current_epoch = excluded.current_epoch",
        )
        .bind(&resp.circle_id)
        .bind(&resp.circle_name)
        .bind(&resp.trust_policy)
        .bind(&cs_name)
        .bind(actual_epoch)
        .execute(pool)
        .await
        .map_err(|e| format!("db insert joined circle failed: {e}"))?;

        // Keep our local `verified` flag on a re-join, but only while the signing key is the one
        // that was verified: `resp.members` is not covered by the response signature.
        for m in &resp.members {
            sqlx::query(
                "INSERT INTO circle_members (circle_id, peer_id, onion_address, display_name, signing_public_key, role, vouched_by, joined_epoch, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(circle_id, peer_id) DO UPDATE SET
                    verified = verified AND signing_public_key = excluded.signing_public_key,
                    onion_address = excluded.onion_address,
                    display_name = excluded.display_name,
                    signing_public_key = excluded.signing_public_key,
                    role = excluded.role,
                    vouched_by = excluded.vouched_by,
                    joined_epoch = excluded.joined_epoch,
                    status = excluded.status",
            )
            .bind(&m.circle_id)
            .bind(&m.peer_id)
            .bind(&m.onion_address)
            .bind(&m.display_name)
            .bind(&m.signing_public_key)
            .bind(&m.role)
            .bind(&m.vouched_by)
            .bind(m.joined_epoch)
            .bind(&m.status)
            .execute(pool)
            .await
            .map_err(|e| format!("db insert joined member failed: {e}"))?;
        }

        Ok(CircleSummary {
            circle_id: resp.circle_id.clone(),
            name: resp.circle_name.clone(),
            trust_policy: resp.trust_policy.clone(),
            ciphersuite: cs_name,
            current_epoch: actual_epoch,
        })
    }

    /// Encrypt a padded message inside the Circle's current hybrid PQ MLS epoch,
    /// link it to the current causal DAG tips, and store it locally.
    pub async fn send_message(
        &mut self,
        pool: &SqlitePool,
        circle_id: &str,
        author_name: &str,
        content: &str,
        shareable: bool,
    ) -> Result<(CircleEnvelopeWire, CircleMessageRecord), String> {
        self.send_message_with_payload(pool, circle_id, author_name, content, shareable, None)
            .await
    }

    /// Like [`Self::send_message`], with an optional typed payload. `content` is still required:
    /// it is what nodes that do not understand the payload will show.
    async fn send_message_with_payload(
        &mut self,
        pool: &SqlitePool,
        circle_id: &str,
        author_name: &str,
        content: &str,
        shareable: bool,
        payload: Option<InnerPayload>,
    ) -> Result<(CircleEnvelopeWire, CircleMessageRecord), String> {
        let (inner, encrypted) = self
            .encrypt_message(pool, circle_id, author_name, content, shareable, payload)
            .await?;
        let mut tx = pool.begin().await.map_err(|e| format!("db error: {e}"))?;
        let sent = self.store_sent_message(&mut tx, circle_id, inner, encrypted).await?;
        tx.commit().await.map_err(|e| format!("db commit message failed: {e}"))?;
        Ok(sent)
    }

    /// Announce a finished [`attachments::store_upload`] to its Circle, as a message carrying the
    /// manifest. The message and the link to its chunks commit together. If this fails, the
    /// upload is deleted: sending it again needs a new key.
    ///
    /// The message is never marked shareable, because a Bridge would forward only its fallback
    /// text.
    pub async fn send_attachment(
        &mut self,
        pool: &SqlitePool,
        author_name: &str,
        upload: PendingUpload,
    ) -> Result<(CircleEnvelopeWire, CircleMessageRecord), String> {
        let result = self.try_send_attachment(pool, author_name, &upload).await;
        if result.is_err() {
            attachments::discard_upload(pool, upload.local_id).await?;
        }
        result
    }

    async fn try_send_attachment(
        &mut self,
        pool: &SqlitePool,
        author_name: &str,
        upload: &PendingUpload,
    ) -> Result<(CircleEnvelopeWire, CircleMessageRecord), String> {
        let circle_id = &upload.circle_id;
        let payload = InnerPayload::new(ATTACHMENT_PAYLOAD_TYPE, &upload.manifest)?;
        let content = upload.manifest.fallback_text();
        let (inner, encrypted) = self
            .encrypt_message(pool, circle_id, author_name, &content, false, Some(payload))
            .await?;

        let mut tx = pool.begin().await.map_err(|e| format!("db error: {e}"))?;
        let (env, record) = self.store_sent_message(&mut tx, circle_id, inner, encrypted).await?;
        attachments::link_upload(
            &mut *tx,
            self.vault.as_deref(),
            upload,
            &record.envelope_id,
            &self.peer_id,
        )
        .await?;
        tx.commit().await.map_err(|e| format!("db commit attachment failed: {e}"))?;
        Ok((env, record))
    }

    /// Build a message and encrypt it in the current epoch. Nothing is stored in `chat.db` yet.
    async fn encrypt_message(
        &mut self,
        pool: &SqlitePool,
        circle_id: &str,
        author_name: &str,
        content: &str,
        shareable: bool,
        payload: Option<InnerPayload>,
    ) -> Result<(CircleInnerMessage, EncryptedInner), String> {
        let content = content.trim();
        if content.is_empty() {
            return Err("message content cannot be empty".into());
        }
        let inner = CircleInnerMessage {
            author_peer_id: self.peer_id.clone(),
            author_name: author_name.trim().to_string(),
            content: content.to_string(),
            client_timestamp: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            shareable,
            payload,
        };
        let inner_json = serde_json::to_vec(&inner).map_err(|e| e.to_string())?;
        let encrypted = self.encrypt_inner(pool, circle_id, &inner_json).await?;
        Ok((inner, encrypted))
    }

    /// Pad and encrypt an encoded inner message in the current epoch.
    async fn encrypt_inner(
        &mut self,
        pool: &SqlitePool,
        circle_id: &str,
        inner_json: &[u8],
    ) -> Result<EncryptedInner, String> {
        let mut group = self.load_group(circle_id)?;
        let epoch = group.epoch().as_u64();
        let parents = self.current_tips(pool, circle_id).await;
        let (padded, padded_bucket) = pad_to_bucket(inner_json)?;

        let mls_out = group
            .create_message(&self.provider, &self.mls_signer, &padded)
            .map_err(|e| format!("MLS create_message failed: {e:?}"))?;

        self.provider.persist()?;

        let mls_bytes = mls_out
            .tls_serialize_detached()
            .map_err(|e| format!("MLS message serialization failed: {e:?}"))?;
        Ok(EncryptedInner { epoch, parents, mls_bytes, padded_bucket })
    }

    /// Store our own message: its envelope, and the text we cannot decrypt from it later.
    async fn store_sent_message(
        &self,
        conn: &mut SqliteConnection,
        circle_id: &str,
        inner: CircleInnerMessage,
        encrypted: EncryptedInner,
    ) -> Result<(CircleEnvelopeWire, CircleMessageRecord), String> {
        let EncryptedInner { epoch, parents, mls_bytes, padded_bucket } = encrypted;
        let env = self
            .store_envelope(
                &mut *conn,
                circle_id,
                epoch,
                "app_message",
                parents,
                &mls_bytes,
                padded_bucket,
            )
            .await?;
        let record = inner.into_record(&env.envelope_id, circle_id, epoch);
        self.store_message(&mut *conn, &record).await?;
        Ok((env, record))
    }

    async fn store_message(
        &self,
        db: impl SqliteExecutor<'_>,
        record: &CircleMessageRecord,
    ) -> Result<(), String> {
        let sealed_content = self.seal_message_for_db(&record.content, &record.envelope_id)?;
        sqlx::query(
            "INSERT OR IGNORE INTO circle_messages (envelope_id, circle_id, author_peer_id, author_name, content, client_timestamp, epoch, shareable) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&record.envelope_id)
        .bind(&record.circle_id)
        .bind(&record.author_peer_id)
        .bind(&record.author_name)
        .bind(&sealed_content)
        .bind(&record.client_timestamp)
        .bind(record.epoch)
        .bind(record.shareable)
        .execute(db)
        .await
        .map_err(|e| format!("db insert circle message failed: {e}"))?;
        Ok(())
    }

    /// Evict a member from a Circle via MLS `remove_members`, advancing the epoch
    /// with fresh hybrid PQ secrets so the evicted member cannot read future messages.
    pub async fn remove_member(
        &mut self,
        pool: &SqlitePool,
        circle_id: &str,
        target_peer_id: &str,
    ) -> Result<CircleEnvelopeWire, String> {
        if target_peer_id == self.peer_id {
            return Err("cannot evict yourself with remove_member".into());
        }

        let mut group = self.load_group(circle_id)?;
        let target_leaf = group
            .members()
            .find_map(|member| {
                let ident = Self::extract_member_identity(&member.credential).ok()?;
                (ident.peer_id == target_peer_id).then_some(member.index)
            })
            .ok_or("target member not found in MLS ratchet tree")?;

        let parents = self.current_tips(pool, circle_id).await;
        let (commit_msg, _welcome, _group_info) = group
            .remove_members(&self.provider, &self.mls_signer, &[target_leaf])
            .map_err(|e| format!("MLS remove_members failed: {e:?}"))?;

        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| format!("MLS merge_pending_commit failed: {e:?}"))?;

        let new_epoch = group.epoch().as_u64();
        self.provider.persist()?;

        sqlx::query("UPDATE circles SET current_epoch = ? WHERE circle_id = ?")
            .bind(new_epoch as i64)
            .bind(circle_id)
            .execute(pool)
            .await
            .map_err(|e| format!("db update epoch failed: {e}"))?;

        sqlx::query(
            "UPDATE circle_members SET status = 'evicted' WHERE circle_id = ? AND peer_id = ?",
        )
        .bind(circle_id)
        .bind(target_peer_id)
        .execute(pool)
        .await
        .map_err(|e| format!("db mark member evicted failed: {e}"))?;

        let commit_bytes = commit_msg
            .tls_serialize_detached()
            .map_err(|e| format!("serialize remove commit failed: {e:?}"))?;

        self.store_envelope(pool, circle_id, new_epoch, "commit", parents, &commit_bytes, 0)
            .await
    }

    /// Verify and process an incoming Circle envelope (MLS Commit or ApplicationMessage).
    /// Messages from prior epochs (before join), wrong Circles, tampered ciphertexts, or
    /// spoofed sender credentials are cryptographically rejected.
    pub async fn process_envelope(
        &mut self,
        pool: &SqlitePool,
        env: &CircleEnvelopeWire,
    ) -> Result<ProcessedEnvelopeOutcome, String> {
        // Deduplicate by envelope_id first
        let exists: Option<(String,)> =
            sqlx::query_as("SELECT envelope_id FROM circle_envelopes WHERE envelope_id = ?")
                .bind(&env.envelope_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| format!("db error: {e}"))?;
        if exists.is_some() {
            return Ok(ProcessedEnvelopeOutcome::DuplicateSkipped);
        }

        let mls_bytes = BASE64_STANDARD
            .decode(&env.mls_ciphertext_b64)
            .map_err(|_| "invalid base64 in envelope ciphertext")?;

        let expected_id = compute_envelope_id(
            &env.circle_id,
            env.epoch,
            &env.kind,
            &env.parents,
            &mls_bytes,
        );
        if env.envelope_id != expected_id {
            return Err("envelope_id hash mismatch".into());
        }

        let mut group = self.load_group(&env.circle_id)?;
        let mls_in = MlsMessageIn::tls_deserialize_exact(&mls_bytes)
            .map_err(|e| format!("invalid TLS MLS message: {e:?}"))?;
        let protocol_msg: ProtocolMessage = mls_in
            .try_into_protocol_message()
            .map_err(|_| "expected MLS ProtocolMessage (Commit/AppMessage)")?;

        let processed = group
            .process_message(&self.provider, protocol_msg)
            .map_err(|e| format!("MLS process_message rejected envelope: {e:?}"))?;

        let msg_epoch = processed.epoch().as_u64();
        let sender_ident = Self::extract_member_identity(processed.credential())?;

        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                group
                    .merge_staged_commit(&self.provider, *staged_commit)
                    .map_err(|e| format!("MLS merge_staged_commit failed: {e:?}"))?;
                let new_epoch = group.epoch().as_u64();
                self.provider.persist()?;

                sqlx::query("UPDATE circles SET current_epoch = ? WHERE circle_id = ?")
                    .bind(new_epoch as i64)
                    .bind(&env.circle_id)
                    .execute(pool)
                    .await
                    .map_err(|e| format!("db update epoch failed: {e}"))?;

                self.store_envelope(
                    pool,
                    &env.circle_id,
                    new_epoch,
                    "commit",
                    env.parents.clone(),
                    &mls_bytes,
                    env.padded_bucket,
                )
                .await?;

                Ok(ProcessedEnvelopeOutcome::CommitMerged { new_epoch })
            }
            ProcessedMessageContent::ApplicationMessage(app_msg) => {
                self.provider.persist()?;
                let raw = app_msg.into_bytes();
                let unpadded = unpad_from_bucket(&raw)?;
                let inner = CircleInnerMessage::decode(unpadded)
                    .map_err(|_| "invalid inner CircleMessage JSON")?;

                // Cryptographically bind inner author_peer_id to the authenticated MLS leaf sender
                if inner.author_peer_id != sender_ident.peer_id {
                    return Err("inner author_peer_id does not match authenticated MLS sender".into());
                }

                // An invalid manifest costs only the attachment; the message keeps its fallback text
                let manifest = inner.payload.as_ref().and_then(|payload| {
                    AttachmentManifest::from_payload(payload).unwrap_or_else(|e| {
                        tracing::warn!("ignoring attachment in {}: {e}", env.envelope_id);
                        None
                    })
                });

                // One transaction: MLS cannot decrypt this envelope again, so a manifest that is
                // not stored along with it is lost.
                let mut tx = pool.begin().await.map_err(|e| format!("db error: {e}"))?;
                self.store_envelope(
                    &mut *tx,
                    &env.circle_id,
                    msg_epoch,
                    "app_message",
                    env.parents.clone(),
                    &mls_bytes,
                    env.padded_bucket,
                )
                .await?;
                let record = inner.into_record(&env.envelope_id, &env.circle_id, msg_epoch);
                self.store_message(&mut *tx, &record).await?;
                if let Some(manifest) = manifest {
                    attachments::store_received_manifest(
                        &mut *tx,
                        self.vault.as_deref(),
                        &record.circle_id,
                        &record.envelope_id,
                        &record.author_peer_id,
                        &manifest,
                    )
                    .await?;
                }
                tx.commit().await.map_err(|e| format!("db commit message failed: {e}"))?;

                Ok(ProcessedEnvelopeOutcome::MessageStored(record))
            }
            ProcessedMessageContent::OwnPrivateMessage
            | ProcessedMessageContent::OwnPendingCommit => {
                Ok(ProcessedEnvelopeOutcome::OwnMessageSkipped)
            }
            ProcessedMessageContent::ProposalMessage(_)
            | ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Err("standalone proposals not yet supported in v1".into())
            }
        }
    }

    async fn current_tips(&self, pool: &SqlitePool, circle_id: &str) -> Vec<String> {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT envelope_id FROM circle_envelopes WHERE circle_id = ? ORDER BY rowid DESC LIMIT 4",
        )
        .bind(circle_id)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        rows.into_iter().map(|(id,)| id).collect()
    }

    async fn store_envelope(
        &self,
        db: impl SqliteExecutor<'_>,
        circle_id: &str,
        epoch: u64,
        kind: &str,
        parents: Vec<String>,
        mls_bytes: &[u8],
        padded_bucket: usize,
    ) -> Result<CircleEnvelopeWire, String> {
        let envelope_id = compute_envelope_id(circle_id, epoch, kind, &parents, mls_bytes);
        let parents_json = serde_json::to_string(&parents).unwrap_or_else(|_| "[]".to_string());

        sqlx::query(
            "INSERT OR IGNORE INTO circle_envelopes (envelope_id, circle_id, epoch, kind, parents_json, mls_ciphertext, padded_bucket) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&envelope_id)
        .bind(circle_id)
        .bind(epoch as i64)
        .bind(kind)
        .bind(&parents_json)
        .bind(mls_bytes)
        .bind(padded_bucket as i64)
        .execute(db)
        .await
        .map_err(|e| format!("db insert envelope failed: {e}"))?;

        Ok(CircleEnvelopeWire {
            envelope_id,
            circle_id: circle_id.to_string(),
            epoch,
            kind: kind.to_string(),
            parents,
            mls_ciphertext_b64: BASE64_STANDARD.encode(mls_bytes),
            padded_bucket,
        })
    }

    pub async fn list_circles(pool: &SqlitePool) -> Result<Vec<CircleSummary>, String> {
        sqlx::query_as(
            "SELECT circle_id, name, trust_policy, ciphersuite, current_epoch FROM circles ORDER BY created_at ASC",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| format!("db list circles failed: {e}"))
    }

    pub async fn list_members(
        pool: &SqlitePool,
        circle_id: &str,
    ) -> Result<Vec<CircleMemberInfo>, String> {
        sqlx::query_as(
            "SELECT circle_id, peer_id, onion_address, display_name, signing_public_key, role, vouched_by, joined_epoch, status, verified FROM circle_members WHERE circle_id = ? ORDER BY joined_epoch ASC",
        )
        .bind(circle_id)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("db list members failed: {e}"))
    }

    /// The newest `MESSAGE_LIST_LIMIT` messages this node stored for the Circle, oldest first.
    pub async fn list_messages(
        &self,
        pool: &SqlitePool,
        circle_id: &str,
    ) -> Result<Vec<CircleMessageRecord>, String> {
        let mut rows: Vec<CircleMessageRecord> = sqlx::query_as(
            "SELECT envelope_id, circle_id, author_peer_id, author_name, content, client_timestamp, epoch, shareable FROM circle_messages WHERE circle_id = ? ORDER BY rowid DESC LIMIT ?",
        )
        .bind(circle_id)
        .bind(MESSAGE_LIST_LIMIT)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("db list circle messages failed: {e}"))?;
        rows.reverse();

        for row in &mut rows {
            row.content = self.open_message_from_db(&row.content, &row.envelope_id)?;
        }
        Ok(rows)
    }

    pub async fn list_envelopes(
        pool: &SqlitePool,
        circle_id: &str,
    ) -> Result<Vec<CircleEnvelopeWire>, String> {
        let rows: Vec<(String, String, i64, String, String, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT envelope_id, circle_id, epoch, kind, parents_json, mls_ciphertext, padded_bucket FROM circle_envelopes WHERE circle_id = ? ORDER BY rowid ASC",
        )
        .bind(circle_id)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("db list envelopes failed: {e}"))?;

        Ok(rows
            .into_iter()
            .map(
                |(envelope_id, circle_id, epoch, kind, parents_json, mls_bytes, padded_bucket)| {
                    let parents: Vec<String> =
                        serde_json::from_str(&parents_json).unwrap_or_default();
                    CircleEnvelopeWire {
                        envelope_id,
                        circle_id,
                        epoch: epoch.max(0) as u64,
                        kind,
                        parents,
                        mls_ciphertext_b64: BASE64_STANDARD.encode(mls_bytes),
                        padded_bucket: padded_bucket.max(0) as usize,
                    }
                },
            )
            .collect())
    }
}

pub fn default_mls_store_path() -> PathBuf {
    Path::new("mls_store.json").to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachments::tests::{info, invalid_manifest_bodies, sample_file, sample_manifest};
    use crate::attachments::{AttachmentLimits, Purpose, TransferState, UploadInfo};
    use sqlx::sqlite::SqlitePoolOptions;

    const ALICE_ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion";
    const BOB_ONION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbd.onion";
    const CAROL_ONION: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccd.onion";

    async fn mem_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        init_circle_tables(&pool).await.unwrap();
        pool
    }

    fn make_engine(onion: &str, seed: u8) -> CircleEngine {
        CircleEngine::new(
            onion.to_string(),
            SigningKey::from_bytes(&[seed; 32]),
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn padding_buckets_roundtrip_and_hide_exact_length() {
        let (p1, b1) = pad_to_bucket(b"hi").unwrap();
        let (p2, b2) = pad_to_bucket(b"a slightly longer message inside 1 KiB").unwrap();
        assert_eq!(b1, 1024);
        assert_eq!(b2, 1024);
        assert_eq!(p1.len(), p2.len());
        assert_eq!(unpad_from_bucket(&p1).unwrap(), b"hi");
        assert_eq!(
            unpad_from_bucket(&p2).unwrap(),
            b"a slightly longer message inside 1 KiB"
        );
    }

    #[tokio::test]
    async fn member_vouch_join_epoch_forward_secrecy_and_eviction() {
        let alice_db = mem_pool().await;
        let bob_db = mem_pool().await;
        let carol_db = mem_pool().await;

        let mut alice = make_engine(ALICE_ONION, 1);
        let mut bob = make_engine(BOB_ONION, 2);
        let mut carol = make_engine(CAROL_ONION, 3);

        // 1. Alice creates a Circle ("Neighborhood") with default MemberVouch policy
        let circle = alice
            .create_circle(&alice_db, "Neighborhood", "Alice")
            .await
            .unwrap();
        assert_eq!(circle.trust_policy, "member_vouch");
        assert_eq!(circle.current_epoch, 0);

        // 2. Alice invites Bob via MemberVouch URI
        let (invite_bob, uri_bob) = alice
            .create_invite(&alice_db, &circle.circle_id, 3600, None)
            .await
            .unwrap();
        assert!(uri_bob.starts_with(INVITE_URI_PREFIX));
        let decoded_bob_invite = CircleInvite::decode_uri(&uri_bob).unwrap();
        assert_eq!(decoded_bob_invite, invite_bob);

        let bob_req = bob.build_join_request(&decoded_bob_invite, "Bob").unwrap();
        let bob_resp = alice.accept_join_request(&alice_db, &bob_req).await.unwrap();
        assert_eq!(bob_resp.vouched_by_peer_id, alice.peer_id());
        assert_eq!(bob_resp.joined_epoch, 1);

        // Replaying the same single-use invite must fail
        assert!(alice.accept_join_request(&alice_db, &bob_req).await.is_err());

        let bob_joined = bob
            .complete_join(&bob_db, &decoded_bob_invite, &bob_resp)
            .await
            .unwrap();
        assert_eq!(bob_joined.current_epoch, 1);

        // 3. Alice sends a message in Epoch 1 (BEFORE Carol joins)
        let (epoch1_env, _) = alice
            .send_message(&alice_db, &circle.circle_id, "Alice", "Secret before Carol", false)
            .await
            .unwrap();
        assert_eq!(epoch1_env.padded_bucket, 1024);

        // Bob decrypts Epoch 1 message cleanly
        let bob_outcome = bob.process_envelope(&bob_db, &epoch1_env).await.unwrap();
        match bob_outcome {
            ProcessedEnvelopeOutcome::MessageStored(rec) => {
                assert_eq!(rec.content, "Secret before Carol");
                assert_eq!(rec.author_peer_id, alice.peer_id());
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        // 4. MemberVouch: Bob (not just steward Alice!) vouches for Carol and invites her
        let (invite_carol, _) = bob
            .create_invite(&bob_db, &circle.circle_id, 3600, None)
            .await
            .unwrap();
        let carol_req = carol.build_join_request(&invite_carol, "Carol").unwrap();
        let carol_resp = bob.accept_join_request(&bob_db, &carol_req).await.unwrap();
        assert_eq!(carol_resp.vouched_by_peer_id, bob.peer_id());
        assert_eq!(carol_resp.joined_epoch, 2);

        // Alice processes Bob's Add Commit to advance to Epoch 2
        let alice_commit_res = alice
            .process_envelope(&alice_db, &carol_resp.commit_envelope)
            .await
            .unwrap();
        assert_eq!(
            alice_commit_res,
            ProcessedEnvelopeOutcome::CommitMerged { new_epoch: 2 }
        );

        // Carol completes join at Epoch 2
        carol
            .complete_join(&carol_db, &invite_carol, &carol_resp)
            .await
            .unwrap();

        // Verify Carol's member table records that Bob vouched for Carol
        let carol_members = CircleEngine::list_members(&carol_db, &circle.circle_id)
            .await
            .unwrap();
        let carol_row = carol_members
            .iter()
            .find(|m| m.peer_id == carol.peer_id())
            .unwrap();
        assert_eq!(carol_row.vouched_by, bob.peer_id());

        // 5. JOIN-EPOCH FORWARD SECRECY: Carol CANNOT decrypt Epoch 1 message sent before she joined!
        assert!(
            carol.process_envelope(&carol_db, &epoch1_env).await.is_err(),
            "new member must NOT be able to decrypt pre-join messages"
        );

        // 6. Carol sends a message in Epoch 2; both Alice and Bob decrypt it
        let (epoch2_env, _) = carol
            .send_message(&carol_db, &circle.circle_id, "Carol", "Hello from Epoch 2!", true)
            .await
            .unwrap();
        match alice.process_envelope(&alice_db, &epoch2_env).await.unwrap() {
            ProcessedEnvelopeOutcome::MessageStored(rec) => {
                assert_eq!(rec.content, "Hello from Epoch 2!");
                assert!(rec.shareable);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match bob.process_envelope(&bob_db, &epoch2_env).await.unwrap() {
            ProcessedEnvelopeOutcome::MessageStored(rec) => {
                assert_eq!(rec.content, "Hello from Epoch 2!");
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 7. POST-EVICTION SECURITY: Alice removes Carol -> Epoch 3
        let remove_env = alice
            .remove_member(&alice_db, &circle.circle_id, carol.peer_id())
            .await
            .unwrap();
        assert_eq!(
            bob.process_envelope(&bob_db, &remove_env).await.unwrap(),
            ProcessedEnvelopeOutcome::CommitMerged { new_epoch: 3 }
        );

        let (epoch3_env, _) = alice
            .send_message(&alice_db, &circle.circle_id, "Alice", "Post-eviction secret", false)
            .await
            .unwrap();

        // Bob decrypts Epoch 3; Carol CANNOT decrypt Epoch 3
        assert!(matches!(
            bob.process_envelope(&bob_db, &epoch3_env).await.unwrap(),
            ProcessedEnvelopeOutcome::MessageStored(r) if r.content == "Post-eviction secret"
        ));
        assert!(
            carol.process_envelope(&carol_db, &epoch3_env).await.is_err(),
            "evicted member must NOT decrypt post-eviction messages"
        );

        // Verify persisted DAG envelopes are retrievable for sync
        let envelopes = CircleEngine::list_envelopes(&alice_db, &circle.circle_id)
            .await
            .unwrap();
        assert!(envelopes.len() >= 4);
    }

    #[tokio::test]
    async fn multi_circle_isolation_and_invite_tampering_rejected() {
        let alice_db = mem_pool().await;
        let bob_db = mem_pool().await;
        let mut alice = make_engine(ALICE_ONION, 11);
        let mut bob = make_engine(BOB_ONION, 12);

        let circle_a = alice.create_circle(&alice_db, "Circle A", "Alice").await.unwrap();
        let circle_b = alice.create_circle(&alice_db, "Circle B", "Alice").await.unwrap();

        // Bob joins Circle A only
        let (inv_a, _) = alice
            .create_invite(&alice_db, &circle_a.circle_id, 3600, None)
            .await
            .unwrap();
        let req_a = bob.build_join_request(&inv_a, "Bob").unwrap();
        let resp_a = alice.accept_join_request(&alice_db, &req_a).await.unwrap();
        bob.complete_join(&bob_db, &inv_a, &resp_a).await.unwrap();

        // Tampered invite fails signature check
        let mut tampered = inv_a.clone();
        tampered.circle_name = "Evil Circle".into();
        assert!(tampered.verify(chrono::Utc::now().timestamp()).is_err());

        // Expired invite fails check
        assert!(inv_a.verify(inv_a.expires_at + 10).is_err());

        // Message in Circle B cannot be processed by Bob (not a member of Circle B)
        let (env_b, _) = alice
            .send_message(&alice_db, &circle_b.circle_id, "Alice", "Circle B eyes only", false)
            .await
            .unwrap();
        assert!(bob.process_envelope(&bob_db, &env_b).await.is_err());

        // Even relabeling Circle B's ciphertext with Circle A's ID fails MLS authentication
        let mut cross_circle_env = env_b.clone();
        cross_circle_env.circle_id = circle_a.circle_id.clone();
        let raw_ct = BASE64_STANDARD.decode(&cross_circle_env.mls_ciphertext_b64).unwrap();
        cross_circle_env.envelope_id = compute_envelope_id(
            &cross_circle_env.circle_id,
            cross_circle_env.epoch,
            &cross_circle_env.kind,
            &cross_circle_env.parents,
            &raw_ct,
        );
        assert!(bob.process_envelope(&bob_db, &cross_circle_env).await.is_err());
    }

    struct TwoNodes {
        alice: CircleEngine,
        alice_db: SqlitePool,
        bob: CircleEngine,
        bob_db: SqlitePool,
        circle_id: String,
    }

    /// Alice creates a Circle and Bob joins it.
    async fn alice_and_bob() -> TwoNodes {
        let alice_db = mem_pool().await;
        let bob_db = mem_pool().await;
        let mut alice = make_engine(ALICE_ONION, 21);
        let mut bob = make_engine(BOB_ONION, 22);
        let circle = alice.create_circle(&alice_db, "Payloads", "Alice").await.unwrap();
        let (invite, _) = alice
            .create_invite(&alice_db, &circle.circle_id, 3600, None)
            .await
            .unwrap();
        let req = bob.build_join_request(&invite, "Bob").unwrap();
        let resp = alice.accept_join_request(&alice_db, &req).await.unwrap();
        bob.complete_join(&bob_db, &invite, &resp).await.unwrap();
        TwoNodes { alice, alice_db, bob, bob_db, circle_id: circle.circle_id }
    }

    /// Bob loses `mls_store.json` but keeps his identity and `chat.db`, so Alice evicts and
    /// re-invites him. (With the old MLS state still present, OpenMLS refuses the Welcome with
    /// `GroupAlreadyExists` before any SQL runs.) `edit` can alter the unsigned member list.
    async fn rejoin_bob(nodes: &mut TwoNodes, edit: impl FnOnce(&mut CircleJoinResponse)) {
        let TwoNodes { alice, alice_db, bob, bob_db, circle_id } = nodes;
        *bob = make_engine(BOB_ONION, 22);
        alice.remove_member(alice_db, circle_id, bob.peer_id()).await.unwrap();
        let (invite, _) = alice.create_invite(alice_db, circle_id, 3600, None).await.unwrap();
        let req = bob.build_join_request(&invite, "Bob").unwrap();
        let mut resp = alice.accept_join_request(alice_db, &req).await.unwrap();
        edit(&mut resp);
        let joined = bob.complete_join(bob_db, &invite, &resp).await.unwrap();
        assert_eq!(joined.current_epoch, 3);
    }

    async fn is_verified(pool: &SqlitePool, circle_id: &str, peer_id: &str) -> bool {
        let members = CircleEngine::list_members(pool, circle_id).await.unwrap();
        members.iter().find(|m| m.peer_id == peer_id).unwrap().verified
    }

    #[tokio::test]
    async fn rejoining_a_circle_keeps_history_and_verified_members() {
        async fn snapshot(n: &TwoNodes) -> (String, Vec<CircleMessageRecord>, i64, i64, String) {
            let envelopes = CircleEngine::list_envelopes(&n.bob_db, &n.circle_id).await.unwrap();
            let count = |sql: &'static str| {
                sqlx::query_scalar::<_, i64>(sql).bind(&n.circle_id).fetch_one(&n.bob_db)
            };
            (
                serde_json::to_string(&envelopes).unwrap(),
                n.bob.list_messages(&n.bob_db, &n.circle_id).await.unwrap(),
                count("SELECT COUNT(*) FROM circle_invites WHERE circle_id = ?").await.unwrap(),
                count("SELECT COUNT(*) FROM lanterns WHERE circle_id = ?").await.unwrap(),
                sqlx::query_scalar("SELECT created_at FROM circles WHERE circle_id = ?")
                    .bind(&n.circle_id)
                    .fetch_one(&n.bob_db)
                    .await
                    .unwrap(),
            )
        }

        let mut nodes = alice_and_bob().await;
        let id = nodes.circle_id.clone();
        for text in ["one", "two"] {
            let (env, _) = nodes
                .alice
                .send_message(&nodes.alice_db, &id, "Alice", text, false)
                .await
                .unwrap();
            nodes.bob.process_envelope(&nodes.bob_db, &env).await.unwrap();
        }
        nodes.bob.send_message(&nodes.bob_db, &id, "Bob", "three", false).await.unwrap();
        nodes.bob.create_invite(&nodes.bob_db, &id, 3600, None).await.unwrap();
        sqlx::query("INSERT INTO lanterns (lantern_id, circle_id, onion_address) VALUES ('l', ?, 'x')")
            .bind(&id)
            .execute(&nodes.bob_db)
            .await
            .unwrap();
        sqlx::query("UPDATE circles SET created_at = '2020-01-01 00:00:00'")
            .execute(&nodes.bob_db)
            .await
            .unwrap();
        let alice_id = nodes.alice.peer_id().to_string();
        CircleEngine::set_member_verified(&nodes.bob_db, &id, &alice_id, true).await.unwrap();

        let before = snapshot(&nodes).await;
        let texts: Vec<_> = before.1.iter().map(|m| m.content.as_str()).collect();
        assert_eq!(texts, ["one", "two", "three"]);
        assert_eq!((before.2, before.3), (1, 1));

        rejoin_bob(&mut nodes, |_| {}).await;

        assert_eq!(snapshot(&nodes).await, before);
        assert!(is_verified(&nodes.bob_db, &id, &alice_id).await);

        // The re-joined node still works at the new epoch
        let (env, _) = nodes
            .alice
            .send_message(&nodes.alice_db, &id, "Alice", "four", false)
            .await
            .unwrap();
        nodes.bob.process_envelope(&nodes.bob_db, &env).await.unwrap();
        assert_eq!(nodes.bob.list_messages(&nodes.bob_db, &id).await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn rejoining_clears_verified_when_a_members_key_changed() {
        let mut nodes = alice_and_bob().await;
        let id = nodes.circle_id.clone();
        let alice_id = nodes.alice.peer_id().to_string();
        CircleEngine::set_member_verified(&nodes.bob_db, &id, &alice_id, true).await.unwrap();

        rejoin_bob(&mut nodes, |resp| {
            let alice = resp.members.iter_mut().find(|m| m.peer_id == alice_id).unwrap();
            alice.signing_public_key = "00".repeat(32);
        })
        .await;

        assert!(!is_verified(&nodes.bob_db, &id, &alice_id).await);
    }

    /// Inner message JSON as another (older, newer, or buggy) node might encode it.
    /// `payload` is raw JSON text, so tests can send values our own types cannot produce.
    fn raw_inner_json(author_peer_id: &str, content: &str, payload: Option<&str>) -> String {
        let payload = payload.map(|p| format!(r#","payload":{p}"#)).unwrap_or_default();
        format!(
            r#"{{"author_peer_id":"{author_peer_id}","author_name":"Alice","content":"{content}","client_timestamp":"2026-01-01 00:00:00","shareable":false{payload}}}"#
        )
    }

    async fn encrypt_raw(
        sender: &mut CircleEngine,
        db: &SqlitePool,
        circle_id: &str,
        json: &str,
    ) -> CircleEnvelopeWire {
        let e = sender.encrypt_inner(db, circle_id, json.as_bytes()).await.unwrap();
        sender
            .store_envelope(db, circle_id, e.epoch, "app_message", e.parents, &e.mls_bytes, e.padded_bucket)
            .await
            .unwrap()
    }

    /// Send raw inner JSON from Alice to Bob, check that Bob records both the envelope and its
    /// text exactly once, and return the payload Bob decoded.
    async fn deliver_raw(nodes: &mut TwoNodes, payload: Option<&str>) -> Option<InnerPayload> {
        let TwoNodes { alice, alice_db, bob, bob_db, circle_id } = nodes;
        let json = raw_inner_json(alice.peer_id(), "fallback text", payload);
        let env = encrypt_raw(alice, alice_db, circle_id, &json).await;
        assert_eq!(env.kind, "app_message");

        let decoded = match bob.process_envelope(bob_db, &env).await.unwrap() {
            ProcessedEnvelopeOutcome::MessageStored(rec) => {
                assert_eq!(rec.content, "fallback text");
                rec.payload
            }
            other => panic!("unexpected outcome for {payload:?}: {other:?}"),
        };

        let envelopes = CircleEngine::list_envelopes(bob_db, circle_id).await.unwrap();
        assert!(envelopes.iter().any(|e| e.envelope_id == env.envelope_id));
        let messages = bob.list_messages(bob_db, circle_id).await.unwrap();
        let stored: Vec<_> = messages.iter().filter(|m| m.envelope_id == env.envelope_id).collect();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].content, "fallback text");

        // Recorded as known, so a re-send on the next sync is a no-op
        assert_eq!(
            bob.process_envelope(bob_db, &env).await.unwrap(),
            ProcessedEnvelopeOutcome::DuplicateSkipped
        );
        decoded.map(|p| *p)
    }

    #[test]
    fn plain_text_inner_message_encoding_is_unchanged_by_payload_field() {
        let old_format = raw_inner_json("peer", "hello", None);
        let inner = CircleInnerMessage::decode(old_format.as_bytes()).unwrap();
        assert_eq!(inner.content, "hello");
        assert_eq!(inner.payload, None);
        assert_eq!(serde_json::to_string(&inner).unwrap(), old_format);
    }

    #[tokio::test]
    async fn old_format_message_without_payload_is_stored() {
        assert_eq!(deliver_raw(&mut alice_and_bob().await, None).await, None);
    }

    #[tokio::test]
    async fn unknown_payload_type_falls_back_to_content_and_is_stored() {
        let json = r#"{"type":"from-the-future/v9","body":{"x":[1,2]},"extra":1}"#;
        let payload = deliver_raw(&mut alice_and_bob().await, Some(json)).await.unwrap();
        assert_eq!(payload.payload_type, "from-the-future/v9");
        assert_eq!(payload.body_as::<Vec<u8>>("some-known-type"), Ok(None));
    }

    #[tokio::test]
    async fn malformed_payload_falls_back_to_content_and_is_stored() {
        let mut nodes = alice_and_bob().await;
        let too_deep = format!("{}{}", "[".repeat(400), "]".repeat(400));
        for payload in [
            "null",
            r#""just a string""#,
            "42",
            "[]",
            "{}",
            r#"{"body":{"no":"type"}}"#,
            r#"{"type":7}"#,
            r#"{"type":""}"#,
            r#"{"type":"t","body":1e999}"#,
            r#"{"type":"a"},"payload":{"type":"b"}"#, // duplicate key
            &too_deep,
        ] {
            assert_eq!(deliver_raw(&mut nodes, Some(payload)).await, None, "payload: {payload}");
        }
    }

    #[tokio::test]
    async fn typed_payload_round_trips_between_two_engines() {
        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct Demo {
            title: String,
            count: u32,
        }
        let demo = Demo { title: "hi".into(), count: 3 };
        let payload = InnerPayload::new("test/demo", &demo).unwrap();

        let TwoNodes { mut alice, alice_db, mut bob, bob_db, circle_id } = alice_and_bob().await;
        let (env, sent) = alice
            .send_message_with_payload(
                &alice_db,
                &circle_id,
                "Alice",
                "demo fallback",
                false,
                Some(payload.clone()),
            )
            .await
            .unwrap();
        assert_eq!(env.kind, "app_message");
        assert_eq!(sent.payload.as_deref(), Some(&payload));

        let ProcessedEnvelopeOutcome::MessageStored(received) =
            bob.process_envelope(&bob_db, &env).await.unwrap()
        else {
            panic!("payload message was not stored");
        };
        assert_eq!(received.content, "demo fallback");
        let received_payload = received.payload.as_ref().unwrap();
        assert_eq!(received_payload.body_as::<Demo>("test/demo"), Ok(Some(demo)));
        assert!(received_payload.body_as::<Vec<u8>>("test/demo").is_err());

        // P1 does not expose the payload to the UI
        assert!(!serde_json::to_string(&received).unwrap().contains("payload"));
    }

    async fn attachment_count(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM circle_attachments").fetch_one(pool).await.unwrap()
    }

    /// Axum handlers need `Send` futures; fails to compile if an upload could not run in one.
    fn require_send<F: std::future::Future + Send>(future: F) -> F {
        future
    }

    /// Store and send a file, as the upload route does.
    async fn send_file(
        sender: &mut CircleEngine,
        db: &SqlitePool,
        circle_id: &str,
        info: UploadInfo<'_>,
        data: &[u8],
    ) -> (CircleEnvelopeWire, CircleMessageRecord) {
        let vault = sender.vault.clone();
        let limits = AttachmentLimits::default();
        let upload =
            require_send(attachments::store_upload(db, vault.as_deref(), circle_id, info, data, &limits))
                .await
                .unwrap();
        require_send(sender.send_attachment(db, "Alice", upload)).await.unwrap()
    }

    #[tokio::test]
    async fn attachment_manifest_is_stored_by_sender_and_receiver() {
        let TwoNodes { mut alice, alice_db, mut bob, bob_db, circle_id } = alice_and_bob().await;
        let data = sample_file(600 * 1024);
        let info = UploadInfo { name: "dir/tour.mp4", mime: "video/mp4", caption: " Our garden " };
        let (env, sent) = send_file(&mut alice, &alice_db, &circle_id, info, &data).await;
        assert_eq!(env.kind, "app_message");
        assert_eq!(sent.content, "📎 tour.mp4 (600.0 KB). Update Hearth to open this attachment.");
        assert!(!sent.shareable);

        let ProcessedEnvelopeOutcome::MessageStored(received) =
            bob.process_envelope(&bob_db, &env).await.unwrap()
        else {
            panic!("attachment message was not stored");
        };
        assert_eq!(received.content, sent.content);

        let id = &env.envelope_id;
        let theirs = attachments::get_attachment(&bob_db, None, &circle_id, id).await.unwrap().unwrap();
        let ours = attachments::get_attachment(&alice_db, None, &circle_id, id).await.unwrap().unwrap();
        assert_eq!(ours.manifest, theirs.manifest);
        assert_eq!(&theirs.manifest_envelope_id, id);
        assert_eq!(theirs.manifest.caption.as_deref(), Some("Our garden"));
        assert_eq!((ours.state, ours.purpose), (TransferState::Ready, Purpose::Own));
        assert_eq!((theirs.state, theirs.purpose), (TransferState::Remote, Purpose::None));
        assert_eq!(ours.author_peer_id, alice.peer_id());
        assert_eq!(theirs.author_peer_id, alice.peer_id());

        // The manifest Bob stored is enough to check and decrypt the chunks
        attachments::reserve_download(&bob_db, &theirs, &AttachmentLimits::default()).await.unwrap();
        for i in attachments::missing_chunks(&bob_db, &theirs).await.unwrap() {
            let chunk = attachments::read_chunk(&alice_db, None, &ours, i).await.unwrap().unwrap();
            attachments::store_received_chunk(&bob_db, None, &theirs, i, &chunk).await.unwrap();
        }
        attachments::verify_file(&bob_db, None, &theirs).await.unwrap();
        let mut copy = attachments::read_plain_chunk(&bob_db, None, &theirs, 0).await.unwrap();
        copy.extend(attachments::read_plain_chunk(&bob_db, None, &theirs, 1).await.unwrap());
        assert!(copy == data);

        // Receiving the envelope again changes nothing
        assert_eq!(
            bob.process_envelope(&bob_db, &env).await.unwrap(),
            ProcessedEnvelopeOutcome::DuplicateSkipped
        );
        assert_eq!(attachment_count(&bob_db).await, 1);
    }

    #[tokio::test]
    async fn invalid_attachment_manifest_stores_the_message_but_no_attachment() {
        let mut nodes = alice_and_bob().await;
        for body in invalid_manifest_bodies() {
            let payload = format!(r#"{{"type":"attachment/v1","body":{body}}}"#);
            // Checks that the message and its fallback text are stored
            deliver_raw(&mut nodes, Some(&payload)).await;
            assert_eq!(attachment_count(&nodes.bob_db).await, 0, "stored {body}");
        }

        // Two messages reusing one attachment_id each get their own row
        let good = serde_json::to_string(&sample_manifest()).unwrap();
        let payload = format!(r#"{{"type":"attachment/v1","body":{good}}}"#);
        deliver_raw(&mut nodes, Some(&payload)).await;
        deliver_raw(&mut nodes, Some(&payload)).await;
        assert_eq!(attachment_count(&nodes.bob_db).await, 2);
    }

    #[tokio::test]
    async fn attachment_claiming_another_author_is_rejected() {
        let TwoNodes { mut alice, alice_db, mut bob, bob_db, circle_id } = alice_and_bob().await;
        let good = serde_json::to_string(&sample_manifest()).unwrap();
        let payload = format!(r#"{{"type":"attachment/v1","body":{good}}}"#);
        let json = raw_inner_json(bob.peer_id(), "forged", Some(&payload));
        let env = encrypt_raw(&mut alice, &alice_db, &circle_id, &json).await;
        assert!(bob.process_envelope(&bob_db, &env).await.is_err());
        assert_eq!(attachment_count(&bob_db).await, 0);
    }

    #[tokio::test]
    async fn attachment_that_cannot_be_sent_leaves_no_rows() {
        let TwoNodes { mut alice, alice_db, circle_id, .. } = alice_and_bob().await;
        let envelopes = CircleEngine::list_envelopes(&alice_db, &circle_id).await.unwrap().len();
        let limits = AttachmentLimits::default();
        let upload =
            attachments::store_upload(&alice_db, None, &circle_id, info("a"), &b"data"[..], &limits)
                .await
                .unwrap();
        // Lose a chunk, so that linking fails after the message was written in the transaction
        sqlx::query("DELETE FROM circle_attachment_chunks").execute(&alice_db).await.unwrap();
        assert!(alice.send_attachment(&alice_db, "Alice", upload).await.is_err());

        assert_eq!(attachment_count(&alice_db).await, 0);
        assert!(alice.list_messages(&alice_db, &circle_id).await.unwrap().is_empty());
        let after = CircleEngine::list_envelopes(&alice_db, &circle_id).await.unwrap().len();
        assert_eq!(after, envelopes);
    }

    #[tokio::test]
    async fn attachments_are_sealed_at_rest_and_survive_reopening_the_database() {
        fn contains(haystack: &[u8], needle: &[u8]) -> bool {
            haystack.windows(needle.len()).any(|w| w == needle)
        }
        async fn open_db(path: &Path) -> SqlitePool {
            let url = format!("sqlite://{}?mode=rwc", path.display());
            let pool = SqlitePoolOptions::new().connect(&url).await.unwrap();
            init_circle_tables(&pool).await.unwrap();
            pool
        }

        let data = sample_file(600 * 1024);
        for passphrase in [Some("strong-vault-passphrase"), None] {
            let path = std::env::temp_dir().join(format!("hearth-test-{:032x}.db", rand::random::<u128>()));
            let db = open_db(&path).await;
            let vault = Arc::new(crate::vault::test_vault(passphrase));
            let mut alice = CircleEngine::new(
                ALICE_ONION.to_string(),
                SigningKey::from_bytes(&[9; 32]),
                None,
                Some(vault.clone()),
            )
            .unwrap();
            let circle_id = alice.create_circle(&db, "Files", "Alice").await.unwrap().circle_id;
            let (env, _) =
                send_file(&mut alice, &db, &circle_id, info("secret-name.mp4"), &data).await;
            let id = &env.envelope_id;
            let att = attachments::get_attachment(&db, Some(&vault), &circle_id, id)
                .await
                .unwrap()
                .unwrap();
            let encrypted =
                attachments::read_chunk(&db, Some(&vault), &att, 0).await.unwrap().unwrap();
            db.close().await;

            let raw = std::fs::read(&path).unwrap();
            let key = BASE64_STANDARD.decode(&att.manifest.file_key).unwrap();
            assert!(!contains(&raw, &data[..64]), "plaintext chunk in chat.db");
            assert!(!contains(&raw, &key), "raw file_key in chat.db");
            // Without a passphrase these are readable, as documented. That also shows that the
            // search finds them when they are there.
            let readable = passphrase.is_none();
            assert_eq!(contains(&raw, att.manifest.file_key.as_bytes()), readable);
            assert_eq!(contains(&raw, b"secret-name"), readable);
            assert_eq!(contains(&raw, &encrypted[..64]), readable);

            // A new process with the same passphrase reads everything back
            let db = open_db(&path).await;
            let vault = crate::vault::test_vault(passphrase);
            let again = attachments::get_attachment(&db, Some(&vault), &circle_id, id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(again.manifest, att.manifest);
            attachments::verify_file(&db, Some(&vault), &again).await.unwrap();
            db.close().await;
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[tokio::test]
    async fn list_messages_returns_the_newest_messages_in_ascending_order() {
        let db = mem_pool().await;
        let vault = Arc::new(crate::vault::test_vault(Some("strong-vault-passphrase")));
        let mut alice = CircleEngine::new(
            ALICE_ONION.to_string(),
            SigningKey::from_bytes(&[8; 32]),
            None,
            Some(vault),
        )
        .unwrap();
        let busy = alice.create_circle(&db, "Busy", "Alice").await.unwrap().circle_id;
        let quiet = alice.create_circle(&db, "Quiet", "Alice").await.unwrap().circle_id;

        let limit = MESSAGE_LIST_LIMIT as usize;
        let mut sent = Vec::new();
        for i in 0..limit + 5 {
            let text = format!("message {i}");
            alice.send_message(&db, &busy, "Alice", &text, false).await.unwrap();
            sent.push(text);
            if i % 50 == 0 {
                alice.send_message(&db, &quiet, "Alice", "elsewhere", false).await.unwrap();
            }

            // At the limit everything is listed; one past it, only the oldest drops out
            if i + 1 == limit || i == limit {
                let listed = alice.list_messages(&db, &busy).await.unwrap();
                assert_eq!(listed.len(), limit);
                assert_eq!(listed[0].content, sent[i + 1 - limit]);
                assert_eq!(listed[limit - 1].content, sent[i]);
            }
        }

        let listed = alice.list_messages(&db, &busy).await.unwrap();
        let texts: Vec<_> = listed.into_iter().map(|m| m.content).collect();
        assert_eq!(texts, sent[5..]);
        assert_eq!(alice.list_messages(&db, &quiet).await.unwrap().len(), 5);
    }

    #[tokio::test]
    async fn circle_messages_are_encrypted_at_rest_in_sqlite_when_vault_enabled() {
        let db = mem_pool().await;
        let vault = Arc::new(crate::vault::test_vault(Some("strong-vault-passphrase")));
        let mut alice = CircleEngine::new(
            ALICE_ONION.to_string(),
            SigningKey::from_bytes(&[7; 32]),
            None,
            Some(vault),
        )
        .unwrap();

        let circle = alice.create_circle(&db, "VaultedCircle", "Alice").await.unwrap();
        let (_, rec) = alice
            .send_message(&db, &circle.circle_id, "Alice", "No plaintext in chat.db!", false)
            .await
            .unwrap();

        // Raw SQLite row is ciphertext with HEARTH_DB_V1 prefix
        let (raw_stored,): (String,) =
            sqlx::query_as("SELECT content FROM circle_messages WHERE envelope_id = ?")
                .bind(&rec.envelope_id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(Vault::is_sealed_db_field(&raw_stored));
        assert!(!raw_stored.contains("No plaintext"));

        // Reading back through CircleEngine unseals cleanly
        let decrypted = alice.list_messages(&db, &circle.circle_id).await.unwrap();
        assert_eq!(decrypted.len(), 1);
        assert_eq!(decrypted[0].content, "No plaintext in chat.db!");

        // Unlocked engine without passphrase fails closed
        let unlocked = CircleEngine::new(
            ALICE_ONION.to_string(),
            SigningKey::from_bytes(&[7; 32]),
            None,
            None,
        )
        .unwrap();
        assert!(unlocked.list_messages(&db, &circle.circle_id).await.is_err());
    }
}
