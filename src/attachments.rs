//! File attachments: the manifest format, chunk encryption, and local storage.
//! Design: `docs/design/media-sharing.md` sections 3 to 5.
//!
//! A file is split into fixed-size chunks, each encrypted under a random per-file key and stored
//! in `circle_attachment_chunks`, never in `circle_envelopes`. The manifest, which holds that key,
//! travels as the typed payload of an ordinary Circle message.
//!
//! To send a file, call [`store_upload`] and then `CircleEngine::send_attachment`. Only the second
//! call needs the engine, so its lock is never held while a file is being read.

// Transfer and playback routes (V6, V9) are not built yet, so outside tests only uploading and
// storing received manifests are used.
#![cfg_attr(not(test), allow(dead_code))]

use base64::prelude::*;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, SqliteExecutor, SqlitePool};
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

use crate::circles::InnerPayload;
use crate::vault::{Vault, DB_BLOB_OVERHEAD};
use crate::{decode_hex_32, push_len_prefixed};

pub const ATTACHMENT_PAYLOAD_TYPE: &str = "attachment/v1";

/// Largest file that can be sent, and the largest a received manifest may describe.
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// Default limit on attachment data kept for one Circle.
pub const CIRCLE_STORAGE_CAP_BYTES: u64 = 1024 * 1024 * 1024;

/// Chunk size for files up to 64 KiB.
const SMALL_CHUNK_BYTES: u32 = 64 * 1024;
const LARGE_CHUNK_BYTES: u32 = 512 * 1024;

const CIPHER_NAME: &str = "chacha20poly1305";
const TAG_LEN: usize = 16;
const HASH_LEN: usize = 32;
/// Most bytes one stored chunk can take beyond its chunk size.
const STORED_CHUNK_OVERHEAD: i64 = (TAG_LEN + DB_BLOB_OVERHEAD) as i64;

const MAX_NAME_BYTES: usize = 120;
const MAX_MIME_BYTES: usize = 127;
const MAX_CAPTION_BYTES: usize = 2000;
const FALLBACK_NAME: &str = "attachment";
const FALLBACK_MIME: &str = "application/octet-stream";

const CHUNK_AAD_DOMAIN: &[u8] = b"hearth-attachment-chunk-v1\0";
const AT_REST_AAD_DOMAIN: &[u8] = b"hearth-attachment-at-rest-v1\0";
/// Takes the place of a chunk index when sealing the manifest. Files never have this many chunks.
const MANIFEST_AT_REST_INDEX: u32 = u32::MAX;

// --- Manifest ---

/// Body of an `attachment/v1` payload. Whoever can read it can read the file.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct AttachmentManifest {
    /// 32 random bytes, lowercase hex. Chosen by the sender, so it may repeat: look attachments up
    /// by the manifest's envelope ID instead.
    pub attachment_id: String,
    /// 32 random bytes, base64.
    pub file_key: String,
    pub cipher: String,
    /// Size of the original file, without padding.
    pub size: u64,
    /// The sender's claim. Never use it to decide how to serve the file.
    pub mime: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    pub chunk_size: u32,
    pub chunk_count: u32,
    /// Base64 of the concatenated BLAKE3 hashes of the encrypted chunks.
    pub chunk_hashes: String,
    /// BLAKE3 of the original file, lowercase hex.
    pub file_hash: String,
}

/// Leaves out `file_key`, so that logging a manifest cannot reveal it.
impl std::fmt::Debug for AttachmentManifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentManifest")
            .field("attachment_id", &self.attachment_id)
            .field("size", &self.size)
            .field("chunk_size", &self.chunk_size)
            .field("chunk_count", &self.chunk_count)
            .finish_non_exhaustive()
    }
}

impl AttachmentManifest {
    /// Read and validate the manifest in a received payload. `Ok(None)` means the payload is of
    /// another type. Errors never quote the payload, which may contain a key.
    pub fn from_payload(payload: &InnerPayload) -> Result<Option<Self>, &'static str> {
        let Some(mut manifest) = payload
            .body_as::<Self>(ATTACHMENT_PAYLOAD_TYPE)
            .map_err(|_| "malformed attachment manifest")?
        else {
            return Ok(None);
        };
        manifest.validate()?;
        manifest.name = sanitize_filename(&manifest.name);
        Ok(Some(manifest))
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !is_lower_hex_32(&self.attachment_id) {
            return Err("invalid attachment_id");
        }
        if self.cipher != CIPHER_NAME {
            return Err("unsupported attachment cipher");
        }
        self.key()?;
        if !(1..=MAX_FILE_BYTES).contains(&self.size) {
            return Err("attachment size out of range");
        }
        if ![SMALL_CHUNK_BYTES, LARGE_CHUNK_BYTES].contains(&self.chunk_size) {
            return Err("unsupported attachment chunk size");
        }
        if u64::from(self.chunk_count) != self.size.div_ceil(u64::from(self.chunk_size)) {
            return Err("attachment chunk count does not match its size");
        }
        if self.hashes()?.len() != self.chunk_count as usize * HASH_LEN {
            return Err("attachment hash list has the wrong length");
        }
        if !is_lower_hex_32(&self.file_hash) {
            return Err("invalid attachment file hash");
        }
        if self.name.is_empty() || self.name.len() > MAX_NAME_BYTES {
            return Err("attachment name length out of range");
        }
        if !is_valid_mime(&self.mime) {
            return Err("invalid attachment MIME type");
        }
        if self.caption.as_ref().is_some_and(|c| c.len() > MAX_CAPTION_BYTES) {
            return Err("attachment caption is too long");
        }
        Ok(())
    }

    /// Message text for nodes that cannot show attachments.
    pub fn fallback_text(&self) -> String {
        format!(
            "📎 {} ({}). Update Hearth to open this attachment.",
            self.name,
            format_size(self.size)
        )
    }

    fn key(&self) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        BASE64_STANDARD
            .decode(&self.file_key)
            .ok()
            .and_then(|key| <[u8; 32]>::try_from(key).ok())
            .map(Zeroizing::new)
            .ok_or("invalid attachment key")
    }

    fn hashes(&self) -> Result<Vec<u8>, &'static str> {
        BASE64_STANDARD
            .decode(&self.chunk_hashes)
            .map_err(|_| "invalid attachment hash list")
    }

    /// Check an encrypted chunk against the manifest. Works without decrypting it.
    pub fn verify_chunk(&self, index: u32, encrypted: &[u8]) -> Result<(), &'static str> {
        if index >= self.chunk_count {
            return Err("attachment chunk index out of range");
        }
        if encrypted.len() != self.chunk_size as usize + TAG_LEN {
            return Err("attachment chunk has the wrong length");
        }
        let hashes = self.hashes()?;
        let expected = hashes
            .chunks_exact(HASH_LEN)
            .nth(index as usize)
            .ok_or("attachment hash list has the wrong length")?;
        if blake3::hash(encrypted).as_bytes() != expected {
            return Err("attachment chunk hash mismatch");
        }
        Ok(())
    }

    /// Verify and decrypt one chunk, without its padding.
    pub fn decrypt_chunk(
        &self,
        circle_id: &str,
        index: u32,
        encrypted: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        self.verify_chunk(index, encrypted)?;
        let mut plain =
            decrypt_padded_chunk(&*self.key()?, circle_id, &self.attachment_id, index, encrypted)?;
        let start = u64::from(index) * u64::from(self.chunk_size);
        let len = (self.size - start).min(u64::from(self.chunk_size)) as usize;
        if plain[len..].iter().any(|&b| b != 0) {
            return Err("attachment chunk padding is not zero");
        }
        plain.truncate(len);
        Ok(plain)
    }
}

fn is_lower_hex_32(s: &str) -> bool {
    decode_hex_32(s).is_some() && !s.bytes().any(|b| b.is_ascii_uppercase())
}

fn is_valid_mime(mime: &str) -> bool {
    (1..=MAX_MIME_BYTES).contains(&mime.len()) && mime.bytes().all(|b| (0x20..0x7F).contains(&b))
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} bytes")
    } else if b < KB * KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{:.1} MB", b / (KB * KB))
    }
}

/// Characters that are invisible or reorder the text around them, which can disguise a name:
/// `gpj.exe` can be made to display as `exe.jpg`.
fn is_unsafe_in_name(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}' | '\u{FEFF}')
}

/// Make an untrusted filename safe to store and show: no directories, unsafe characters, leading
/// dots, or reserved Windows names, and at most `MAX_NAME_BYTES` bytes.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base.chars().filter(|&c| !is_unsafe_in_name(c)).collect();
    let trim_end = |s: &str| s.trim_end_matches(|c: char| c == '.' || c.is_whitespace()).to_string();
    let mut name = trim_end(cleaned.trim_start_matches(|c: char| c == '.' || c.is_whitespace()));

    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    let is_numbered_device = |prefix: &str| {
        stem.strip_prefix(prefix)
            .is_some_and(|n| n.len() == 1 && matches!(n.as_bytes()[0], b'1'..=b'9'))
    };
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || is_numbered_device("COM")
        || is_numbered_device("LPT")
    {
        name.insert(0, '_');
    }

    if name.len() > MAX_NAME_BYTES {
        // Shorten the part before the extension, so the file type stays visible
        let ext = match name.rfind('.') {
            Some(dot) if name.len() - dot <= 16 => name.split_off(dot),
            _ => String::new(),
        };
        let mut end = (MAX_NAME_BYTES - ext.len()).min(name.len());
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name = trim_end(&name[..end]) + &ext;
    }
    if name.is_empty() {
        name.push_str(FALLBACK_NAME);
    }
    name
}

// --- Chunk encryption ---

fn chunk_nonce(index: u32) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[8..].copy_from_slice(&index.to_be_bytes());
    nonce.into()
}

fn chunk_aad(circle_id: &str, attachment_id: &str, index: u32) -> Vec<u8> {
    let mut aad = CHUNK_AAD_DOMAIN.to_vec();
    push_len_prefixed(&mut aad, circle_id.as_bytes());
    push_len_prefixed(&mut aad, attachment_id.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad
}

/// Encrypt one padded chunk. The nonce is the index, so a key must encrypt each index only once.
fn encrypt_padded_chunk(
    key: &[u8; 32],
    circle_id: &str,
    attachment_id: &str,
    index: u32,
    padded: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let aad = chunk_aad(circle_id, attachment_id, index);
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(&chunk_nonce(index), Payload { msg: padded, aad: &aad })
        .map_err(|_| "attachment chunk encryption failed")
}

fn decrypt_padded_chunk(
    key: &[u8; 32],
    circle_id: &str,
    attachment_id: &str,
    index: u32,
    encrypted: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let aad = chunk_aad(circle_id, attachment_id, index);
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(&chunk_nonce(index), Payload { msg: encrypted, aad: &aad })
        .map_err(|_| "attachment chunk decryption failed")
}

// --- Sealing at rest ---

fn at_rest_aad(attachment_id: &str, index: u32) -> Vec<u8> {
    let mut aad = AT_REST_AAD_DOMAIN.to_vec();
    push_len_prefixed(&mut aad, attachment_id.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad
}

/// Without a vault or passphrase this stores `data` unchanged; see [`Vault::seal_db_bytes`].
fn seal(vault: Option<&Vault>, attachment_id: &str, index: u32, data: &[u8]) -> Result<Vec<u8>, String> {
    match vault {
        Some(v) => v.seal_db_bytes(data, &at_rest_aad(attachment_id, index)),
        None => Ok(data.to_vec()),
    }
}

fn open(vault: Option<&Vault>, attachment_id: &str, index: u32, stored: Vec<u8>) -> Result<Vec<u8>, String> {
    match vault {
        Some(v) => v.open_db_bytes(&stored, &at_rest_aad(attachment_id, index)),
        None if Vault::is_sealed_db_blob(&stored) => {
            Err("encrypted attachment requires HEARTH_PASSPHRASE".into())
        }
        None => Ok(stored),
    }
}

fn seal_manifest(vault: Option<&Vault>, manifest: &AttachmentManifest) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    seal(vault, &manifest.attachment_id, MANIFEST_AT_REST_INDEX, &json)
}

// --- Storage ---

#[derive(sqlx::Type, Clone, Copy, Debug, PartialEq, Eq)]
#[sqlx(rename_all = "lowercase")]
pub enum TransferState {
    /// A local upload whose manifest has not been sent. Deleted at startup.
    Uploading,
    /// Only the manifest is here.
    Remote,
    Queued,
    Downloading,
    Paused,
    Ready,
    Failed,
    Unavailable,
    /// The chunks were deleted from this node; the manifest is kept.
    Deleted,
}

/// Why this node keeps the chunks.
#[derive(sqlx::Type, Clone, Copy, Debug, PartialEq, Eq)]
#[sqlx(rename_all = "lowercase")]
pub enum Purpose {
    /// Nobody asked for them.
    None,
    /// Sent from this node.
    Own,
    /// The user asked for the download.
    Wanted,
    /// Held briefly for another member. Has its own cap, separate from the Circle's.
    Relay,
}

/// A stored attachment with its manifest unsealed.
#[derive(Clone, Debug)]
pub struct StoredAttachment {
    pub local_id: i64,
    pub circle_id: String,
    pub manifest_envelope_id: String,
    pub author_peer_id: String,
    pub state: TransferState,
    pub purpose: Purpose,
    pub manifest: AttachmentManifest,
}

/// Store the manifest of a message just received. `author_peer_id` must be the MLS-authenticated
/// sender. Run it in the transaction that stores the envelope.
pub async fn store_received_manifest(
    db: impl SqliteExecutor<'_>,
    vault: Option<&Vault>,
    circle_id: &str,
    manifest_envelope_id: &str,
    author_peer_id: &str,
    manifest: &AttachmentManifest,
) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO circle_attachments (circle_id, manifest_envelope_id, attachment_id, author_peer_id, meta_sealed, size, chunk_size, chunk_count, state, purpose, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, unixepoch())
         ON CONFLICT(circle_id, manifest_envelope_id) DO NOTHING",
    )
    .bind(circle_id)
    .bind(manifest_envelope_id)
    .bind(&manifest.attachment_id)
    .bind(author_peer_id)
    .bind(seal_manifest(vault, manifest)?)
    .bind(manifest.size as i64)
    .bind(manifest.chunk_size)
    .bind(manifest.chunk_count)
    .bind(TransferState::Remote)
    .bind(Purpose::None)
    .execute(db)
    .await
    .map_err(|e| format!("db insert attachment failed: {e}"))?;
    Ok(())
}

pub async fn get_attachment(
    pool: &SqlitePool,
    vault: Option<&Vault>,
    circle_id: &str,
    manifest_envelope_id: &str,
) -> Result<Option<StoredAttachment>, String> {
    #[derive(FromRow)]
    struct Row {
        local_id: i64,
        attachment_id: String,
        author_peer_id: String,
        meta_sealed: Vec<u8>,
        state: TransferState,
        purpose: Purpose,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT local_id, attachment_id, author_peer_id, meta_sealed, state, purpose FROM circle_attachments WHERE circle_id = ? AND manifest_envelope_id = ?",
    )
    .bind(circle_id)
    .bind(manifest_envelope_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("db read attachment failed: {e}"))?;
    let Some(row) = row else {
        return Ok(None);
    };

    let json = open(vault, &row.attachment_id, MANIFEST_AT_REST_INDEX, row.meta_sealed)?;
    let manifest: AttachmentManifest =
        serde_json::from_slice(&json).map_err(|_| "corrupt stored attachment manifest")?;
    manifest.validate()?;
    if manifest.attachment_id != row.attachment_id {
        return Err("stored attachment manifest does not match its row".into());
    }
    Ok(Some(StoredAttachment {
        local_id: row.local_id,
        circle_id: circle_id.to_string(),
        manifest_envelope_id: manifest_envelope_id.to_string(),
        author_peer_id: row.author_peer_id,
        state: row.state,
        purpose: row.purpose,
        manifest,
    }))
}

/// Remove this node's chunks but keep the manifest, so the file can be downloaded again.
pub async fn delete_attachment_data(pool: &SqlitePool, local_id: i64) -> Result<(), String> {
    let err = |e| format!("db delete attachment failed: {e}");
    let mut tx = pool.begin().await.map_err(err)?;
    sqlx::query(
        "UPDATE circle_attachments SET state = ?, purpose = ?, updated_at = unixepoch() WHERE local_id = ? AND state <> ?",
    )
    .bind(TransferState::Deleted)
    .bind(Purpose::None)
    .bind(local_id)
    .bind(TransferState::Uploading)
    .execute(&mut *tx)
    .await
    .map_err(err)?;
    sqlx::query("DELETE FROM circle_attachment_chunks WHERE local_id = ?")
        .bind(local_id)
        .execute(&mut *tx)
        .await
        .map_err(err)?;
    tx.commit().await.map_err(err)
}

/// Remove an attachment entirely, manifest and chunks. A received manifest cannot be recovered.
pub async fn delete_attachment(pool: &SqlitePool, local_id: i64) -> Result<(), String> {
    sqlx::query("DELETE FROM circle_attachments WHERE local_id = ?")
        .bind(local_id)
        .execute(pool)
        .await
        .map_err(|e| format!("db delete attachment failed: {e}"))?;
    Ok(())
}

/// Store a chunk received from another member, after checking it against the manifest. Refused
/// unless a download is open, which also means its space is already reserved under the cap.
pub async fn store_received_chunk(
    pool: &SqlitePool,
    vault: Option<&Vault>,
    att: &StoredAttachment,
    index: u32,
    encrypted: &[u8],
) -> Result<(), String> {
    att.manifest.verify_chunk(index, encrypted)?;
    let sealed = seal(vault, &att.manifest.attachment_id, index, encrypted)?;
    let stored = sqlx::query(
        "INSERT INTO circle_attachment_chunks (local_id, chunk_index, data)
         SELECT ?1, ?2, ?3 WHERE EXISTS (
             SELECT 1 FROM circle_attachments
             WHERE local_id = ?1 AND state IN ('queued', 'downloading', 'paused'))
         ON CONFLICT(local_id, chunk_index) DO UPDATE SET data = excluded.data",
    )
    .bind(att.local_id)
    .bind(index)
    .bind(sealed)
    .execute(pool)
    .await
    .map_err(|e| format!("db insert attachment chunk failed: {e}"))?;
    if stored.rows_affected() == 0 {
        return Err("no download is open for this attachment".into());
    }
    Ok(())
}

/// The encrypted chunk as it travels between members, or `None` if this node does not have it.
pub async fn read_chunk(
    pool: &SqlitePool,
    vault: Option<&Vault>,
    att: &StoredAttachment,
    index: u32,
) -> Result<Option<Vec<u8>>, String> {
    let stored: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT data FROM circle_attachment_chunks WHERE local_id = ? AND chunk_index = ?",
    )
    .bind(att.local_id)
    .bind(index)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("db read attachment chunk failed: {e}"))?;
    stored
        .map(|data| open(vault, &att.manifest.attachment_id, index, data))
        .transpose()
}

/// One chunk of the original file. Reads and decrypts only that chunk.
pub async fn read_plain_chunk(
    pool: &SqlitePool,
    vault: Option<&Vault>,
    att: &StoredAttachment,
    index: u32,
) -> Result<Vec<u8>, String> {
    let encrypted = read_chunk(pool, vault, att, index)
        .await?
        .ok_or("attachment chunk is missing")?;
    Ok(att.manifest.decrypt_chunk(&att.circle_id, index, &encrypted)?)
}

/// Check the assembled file against `file_hash`, one chunk at a time.
pub async fn verify_file(
    pool: &SqlitePool,
    vault: Option<&Vault>,
    att: &StoredAttachment,
) -> Result<(), String> {
    let mut hasher = blake3::Hasher::new();
    for index in 0..att.manifest.chunk_count {
        hasher.update(&read_plain_chunk(pool, vault, att, index).await?);
    }
    if hex::encode(hasher.finalize().as_bytes()) != att.manifest.file_hash {
        return Err("attachment file hash mismatch".into());
    }
    Ok(())
}

/// Indexes of the chunks this node does not have, in order.
pub async fn missing_chunks(pool: &SqlitePool, att: &StoredAttachment) -> Result<Vec<u32>, String> {
    let present: Vec<u32> = sqlx::query_scalar(
        "SELECT chunk_index FROM circle_attachment_chunks WHERE local_id = ? ORDER BY chunk_index",
    )
    .bind(att.local_id)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("db list attachment chunks failed: {e}"))?;
    Ok((0..att.manifest.chunk_count)
        .filter(|index| present.binary_search(index).is_err())
        .collect())
}

// --- Storage cap ---

/// Attachment data counted against a Circle's cap. Relay chunks are excluded.
#[derive(FromRow, Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircleUsage {
    /// Bytes of chunk data in `chat.db`.
    pub stored: i64,
    /// Bytes that open downloads still need.
    pub reserved: i64,
}

/// SQL for the two `CircleUsage` values, with the Circle ID as `?1`.
fn usage_sql() -> (String, String) {
    let stored = "(SELECT COALESCE(SUM(LENGTH(c.data)), 0)
          FROM circle_attachments a JOIN circle_attachment_chunks c ON c.local_id = a.local_id
          WHERE a.circle_id = ?1 AND a.purpose <> 'relay')";
    let reserved = format!(
        "(SELECT COALESCE(SUM((a.chunk_size + {STORED_CHUNK_OVERHEAD}) * (a.chunk_count
              - (SELECT COUNT(*) FROM circle_attachment_chunks c WHERE c.local_id = a.local_id))), 0)
          FROM circle_attachments a
          WHERE a.circle_id = ?1 AND a.purpose <> 'relay'
              AND a.state IN ('queued', 'downloading', 'paused'))"
    );
    (stored.to_string(), reserved)
}

pub async fn circle_usage(pool: &SqlitePool, circle_id: &str) -> Result<CircleUsage, String> {
    let (stored, reserved) = usage_sql();
    sqlx::query_as(&format!("SELECT {stored} AS stored, {reserved} AS reserved"))
        .bind(circle_id)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("db read attachment usage failed: {e}"))
}

#[derive(Clone, Copy, Debug)]
pub struct AttachmentLimits {
    /// Values above `MAX_FILE_BYTES` have no effect, since other nodes would reject the manifest.
    pub max_file_bytes: u64,
    pub circle_cap_bytes: u64,
}

impl Default for AttachmentLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_FILE_BYTES,
            circle_cap_bytes: CIRCLE_STORAGE_CAP_BYTES,
        }
    }
}

impl AttachmentLimits {
    /// The largest file allowed, whatever `max_file_bytes` is set to.
    pub fn max_file_size(&self) -> u64 {
        self.max_file_bytes.min(MAX_FILE_BYTES)
    }

    pub fn check_file_size(&self, size: u64) -> Result<(), UploadError> {
        if size == 0 {
            return Err(UploadError::BadInput("file is empty".into()));
        }
        if size > self.max_file_size() {
            return Err(UploadError::TooLarge(self.too_large_error()));
        }
        Ok(())
    }

    pub fn too_large_error(&self) -> String {
        format!("file is larger than the {} limit", format_size(self.max_file_size()))
    }

    fn cap_error(&self) -> String {
        format!(
            "this Circle's {} attachment storage limit is reached",
            format_size(self.circle_cap_bytes)
        )
    }

    fn cap_sql_value(&self) -> i64 {
        i64::try_from(self.circle_cap_bytes).unwrap_or(i64::MAX)
    }
}

/// Queue a download the user asked for and reserve its space, or fail if the missing chunks would
/// not fit under the Circle's cap. The check and the change are one statement, so two downloads
/// cannot both claim the last of the space.
pub async fn reserve_download(
    pool: &SqlitePool,
    att: &StoredAttachment,
    limits: &AttachmentLimits,
) -> Result<(), String> {
    let (stored, reserved) = usage_sql();
    let missing = missing_chunks(pool, att).await?.len() as i64;
    let needed = missing * (i64::from(att.manifest.chunk_size) + STORED_CHUNK_OVERHEAD);
    let updated = sqlx::query(&format!(
        "UPDATE circle_attachments SET state = 'queued', purpose = 'wanted', updated_at = unixepoch()
         WHERE circle_id = ?1 AND local_id = ?2
             AND state IN ('remote', 'failed', 'unavailable', 'deleted')
             AND {stored} + {reserved} + ?3 <= ?4"
    ))
    .bind(&att.circle_id)
    .bind(att.local_id)
    .bind(needed)
    .bind(limits.cap_sql_value())
    .execute(pool)
    .await
    .map_err(|e| format!("db queue attachment failed: {e}"))?;
    if updated.rows_affected() == 1 {
        return Ok(());
    }

    let state: Option<TransferState> =
        sqlx::query_scalar("SELECT state FROM circle_attachments WHERE local_id = ?")
            .bind(att.local_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("db read attachment failed: {e}"))?;
    match state {
        Some(
            TransferState::Remote
            | TransferState::Failed
            | TransferState::Unavailable
            | TransferState::Deleted,
        ) => Err(limits.cap_error()),
        Some(_) => Err("this attachment is already downloaded or in progress".into()),
        None => Err("attachment not found".into()),
    }
}

// --- Upload ---

/// Why an upload was refused, so that a route can choose a status code.
#[derive(Debug)]
pub enum UploadError {
    BadInput(String),
    TooLarge(String),
    /// The Circle's storage cap is reached.
    StorageFull(String),
    /// The file could not be read to its end.
    Read(std::io::Error),
    Internal(String),
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadInput(e) | Self::TooLarge(e) | Self::StorageFull(e) | Self::Internal(e) => {
                f.write_str(e)
            }
            Self::Read(e) => write!(f, "reading the file failed: {e}"),
        }
    }
}

impl From<String> for UploadError {
    fn from(e: String) -> Self {
        Self::Internal(e)
    }
}

impl From<&str> for UploadError {
    fn from(e: &str) -> Self {
        Self::Internal(e.into())
    }
}

/// What the uploader says about a file. All of it is untrusted.
#[derive(Clone, Copy, Debug, Default)]
pub struct UploadInfo<'a> {
    pub name: &'a str,
    pub mime: &'a str,
    pub caption: &'a str,
}

/// A file that is encrypted and stored but not announced yet. Pass it to
/// `CircleEngine::send_attachment`, or to [`discard_upload`].
#[derive(Debug)]
pub struct PendingUpload {
    pub local_id: i64,
    pub circle_id: String,
    pub manifest: AttachmentManifest,
}

/// Encrypt and store a file as it is read, holding only a few chunk-sized buffers in memory.
/// Stops as soon as the file or the Circle's storage passes its limit.
///
/// On error nothing is kept. If the returned future is dropped midway, the partial upload stays
/// until [`delete_unfinished_uploads`] runs at the next start, so run it in a task that outlives
/// the request, as the upload route does.
pub async fn store_upload<R: AsyncRead + Unpin>(
    pool: &SqlitePool,
    vault: Option<&Vault>,
    circle_id: &str,
    info: UploadInfo<'_>,
    reader: R,
    limits: &AttachmentLimits,
) -> Result<PendingUpload, UploadError> {
    let caption = info.caption.trim();
    if caption.len() > MAX_CAPTION_BYTES {
        let e = format!("caption is longer than {MAX_CAPTION_BYTES} bytes");
        return Err(UploadError::BadInput(e));
    }
    let mime = info.mime.trim();

    let mut rng = rand::rngs::OsRng;
    let mut attachment_id = [0u8; 32];
    rng.fill_bytes(&mut attachment_id);
    let mut key = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *key);

    // Sizes, hashes, and the author are filled in by `link_upload`. The key stays in memory until
    // then, so an interrupted upload leaves nothing that can be decrypted.
    let mut manifest = AttachmentManifest {
        attachment_id: hex::encode(attachment_id),
        file_key: BASE64_STANDARD.encode(*key),
        cipher: CIPHER_NAME.to_string(),
        size: 0,
        mime: if is_valid_mime(mime) { mime } else { FALLBACK_MIME }.to_string(),
        name: sanitize_filename(info.name),
        caption: (!caption.is_empty()).then(|| caption.to_string()),
        chunk_size: 0,
        chunk_count: 0,
        chunk_hashes: String::new(),
        file_hash: String::new(),
    };
    let local_id = sqlx::query(
        "INSERT INTO circle_attachments (circle_id, attachment_id, author_peer_id, meta_sealed, size, chunk_size, chunk_count, state, purpose, updated_at)
         VALUES (?, ?, '', x'', 0, 0, 0, ?, ?, unixepoch())",
    )
    .bind(circle_id)
    .bind(&manifest.attachment_id)
    .bind(TransferState::Uploading)
    .bind(Purpose::Own)
    .execute(pool)
    .await
    .map_err(|e| format!("db insert attachment failed: {e}"))?
    .last_insert_rowid();

    let stored = store_upload_chunks(pool, vault, circle_id, local_id, &key, &mut manifest, reader, limits)
        .await
        .and_then(|()| Ok(manifest.validate()?));
    if let Err(e) = stored {
        discard_upload(pool, local_id).await?;
        return Err(e);
    }
    Ok(PendingUpload {
        local_id,
        circle_id: circle_id.to_string(),
        manifest,
    })
}

#[allow(clippy::too_many_arguments)]
async fn store_upload_chunks<R: AsyncRead + Unpin>(
    pool: &SqlitePool,
    vault: Option<&Vault>,
    circle_id: &str,
    local_id: i64,
    key: &[u8; 32],
    manifest: &mut AttachmentManifest,
    mut reader: R,
    limits: &AttachmentLimits,
) -> Result<(), UploadError> {
    let (stored, reserved) = usage_sql();
    // The check and the insert are one statement, so parallel uploads cannot pass the cap together
    let insert_sql = format!(
        "INSERT INTO circle_attachment_chunks (local_id, chunk_index, data)
         SELECT ?2, ?3, ?4 WHERE {stored} + {reserved} + LENGTH(?4) <= ?5"
    );

    let mut file_hasher = blake3::Hasher::new();
    let mut chunk_hashes = Vec::new();
    let mut buf = Zeroizing::new(vec![0u8; LARGE_CHUNK_BYTES as usize]);
    loop {
        let len = read_full(&mut reader, &mut buf).await.map_err(UploadError::Read)?;
        if len == 0 {
            break;
        }
        manifest.size += len as u64;
        limits.check_file_size(manifest.size)?;
        file_hasher.update(&buf[..len]);

        let index = manifest.chunk_count;
        if index == 0 {
            // A first read this short means the whole file fits in one small chunk
            manifest.chunk_size = if len <= SMALL_CHUNK_BYTES as usize {
                SMALL_CHUNK_BYTES
            } else {
                LARGE_CHUNK_BYTES
            };
        }
        buf[len..].fill(0);
        let padded = &buf[..manifest.chunk_size as usize];
        let encrypted =
            encrypt_padded_chunk(key, circle_id, &manifest.attachment_id, index, padded)?;
        chunk_hashes.extend_from_slice(blake3::hash(&encrypted).as_bytes());

        let inserted = sqlx::query(&insert_sql)
            .bind(circle_id)
            .bind(local_id)
            .bind(index)
            .bind(seal(vault, &manifest.attachment_id, index, &encrypted)?)
            .bind(limits.cap_sql_value())
            .execute(pool)
            .await
            .map_err(|e| format!("db insert attachment chunk failed: {e}"))?;
        if inserted.rows_affected() == 0 {
            return Err(UploadError::StorageFull(limits.cap_error()));
        }
        manifest.chunk_count += 1;
        if len < buf.len() {
            break;
        }
    }
    limits.check_file_size(manifest.size)?;
    manifest.chunk_hashes = BASE64_STANDARD.encode(chunk_hashes);
    manifest.file_hash = hex::encode(file_hasher.finalize().as_bytes());
    Ok(())
}

/// Fill `buf`, stopping early only at the end of the input. Returns the bytes read.
async fn read_full(reader: &mut (impl AsyncRead + Unpin), buf: &mut [u8]) -> std::io::Result<usize> {
    let mut len = 0;
    while len < buf.len() {
        match reader.read(&mut buf[len..]).await? {
            0 => break,
            n => len += n,
        }
    }
    Ok(len)
}

/// Turn a finished upload into a sent attachment. Run it in the transaction that stores the
/// message carrying the manifest.
pub async fn link_upload(
    db: impl SqliteExecutor<'_>,
    vault: Option<&Vault>,
    upload: &PendingUpload,
    manifest_envelope_id: &str,
    author_peer_id: &str,
) -> Result<(), String> {
    let manifest = &upload.manifest;
    let linked = sqlx::query(
        "UPDATE circle_attachments
         SET manifest_envelope_id = ?1, author_peer_id = ?2, meta_sealed = ?3, size = ?4,
             chunk_size = ?5, chunk_count = ?6, state = 'ready', updated_at = unixepoch()
         WHERE local_id = ?7 AND circle_id = ?8 AND state = 'uploading'
             AND (SELECT COUNT(*) FROM circle_attachment_chunks WHERE local_id = ?7) = ?6",
    )
    .bind(manifest_envelope_id)
    .bind(author_peer_id)
    .bind(seal_manifest(vault, manifest)?)
    .bind(manifest.size as i64)
    .bind(manifest.chunk_size)
    .bind(manifest.chunk_count)
    .bind(upload.local_id)
    .bind(&upload.circle_id)
    .execute(db)
    .await
    .map_err(|e| format!("db link attachment failed: {e}"))?;
    if linked.rows_affected() != 1 {
        return Err("the upload is incomplete or was cancelled".into());
    }
    Ok(())
}

/// Delete an upload that was not sent. Does nothing to an attachment that was.
pub async fn discard_upload(pool: &SqlitePool, local_id: i64) -> Result<(), String> {
    sqlx::query("DELETE FROM circle_attachments WHERE local_id = ? AND state = 'uploading'")
        .bind(local_id)
        .execute(pool)
        .await
        .map_err(|e| format!("db delete upload failed: {e}"))?;
    Ok(())
}

/// Delete uploads left behind by a crash or a dropped connection. Call only at startup: it cannot
/// tell them from uploads still running.
pub async fn delete_unfinished_uploads(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM circle_attachments WHERE state = 'uploading'")
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::circles::init_circle_tables;
    use crate::vault::test_vault;
    use sqlx::sqlite::SqlitePoolOptions;

    const CIRCLE: &str = "c1";
    const LARGE: usize = LARGE_CHUNK_BYTES as usize;
    const SMALL: usize = SMALL_CHUNK_BYTES as usize;

    async fn pool_with_circle() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        init_circle_tables(&pool).await.unwrap();
        for id in [CIRCLE, "c2"] {
            sqlx::query("INSERT INTO circles (circle_id, name, ciphersuite) VALUES (?, 'n', 'x')")
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
        pool
    }

    /// Bytes that differ between positions and between chunks.
    pub(crate) fn sample_file(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ (i / LARGE) as u8 | 1).collect()
    }

    pub(crate) fn info(name: &str) -> UploadInfo<'_> {
        UploadInfo { name, mime: "video/mp4", caption: "" }
    }

    async fn upload(pool: &SqlitePool, vault: Option<&Vault>, data: &[u8]) -> PendingUpload {
        store_upload(pool, vault, CIRCLE, info("a.mp4"), data, &AttachmentLimits::default())
            .await
            .unwrap()
    }

    /// Upload and link, as `send_attachment` does, under a made-up envelope ID.
    async fn sent(pool: &SqlitePool, vault: Option<&Vault>, env: &str, data: &[u8]) -> StoredAttachment {
        let pending = upload(pool, vault, data).await;
        link_upload(pool, vault, &pending, env, "alice").await.unwrap();
        get_attachment(pool, vault, CIRCLE, env).await.unwrap().unwrap()
    }

    /// Store `att`'s manifest as if received in another message.
    async fn received(pool: &SqlitePool, env: &str, att: &StoredAttachment) -> StoredAttachment {
        store_received_manifest(pool, None, CIRCLE, env, "alice", &att.manifest).await.unwrap();
        get_attachment(pool, None, CIRCLE, env).await.unwrap().unwrap()
    }

    async fn read_all(pool: &SqlitePool, vault: Option<&Vault>, att: &StoredAttachment) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..att.manifest.chunk_count {
            out.extend(read_plain_chunk(pool, vault, att, i).await.unwrap());
        }
        out
    }

    async fn count(pool: &SqlitePool, table: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn chunks_round_trip_at_every_size_boundary() {
        let pool = pool_with_circle().await;
        for (i, (len, chunk_size, chunk_count)) in [
            (1, SMALL, 1),
            (SMALL, SMALL, 1),
            (SMALL + 1, LARGE, 1),
            (LARGE, LARGE, 1),
            (LARGE + 1, LARGE, 2),
            (2 * LARGE, LARGE, 2),
            (2 * LARGE + 777, LARGE, 3),
        ]
        .into_iter()
        .enumerate()
        {
            let data = sample_file(len);
            let att = sent(&pool, None, &format!("env{i}"), &data).await;
            assert_eq!(att.manifest.size, len as u64);
            assert_eq!(att.manifest.chunk_size as usize, chunk_size, "len {len}");
            assert_eq!(att.manifest.chunk_count, chunk_count, "len {len}");
            assert_eq!((att.state, att.purpose), (TransferState::Ready, Purpose::Own));

            // Every encrypted chunk has the same length, whatever the file size
            for index in 0..chunk_count {
                let chunk = read_chunk(&pool, None, &att, index).await.unwrap().unwrap();
                assert_eq!(chunk.len(), chunk_size + TAG_LEN);
            }
            assert!(read_all(&pool, None, &att).await == data, "len {len}");
            verify_file(&pool, None, &att).await.unwrap();
        }
    }

    #[tokio::test]
    async fn reader_returning_short_reads_gives_the_same_chunks() {
        let pool = pool_with_circle().await;
        let data = sample_file(LARGE + 5000);
        let (mut tx, rx) = tokio::io::duplex(1000);
        let feed = data.clone();
        let writer = tokio::spawn(async move {
            tokio::io::AsyncWriteExt::write_all(&mut tx, &feed).await.unwrap();
        });
        let pending = store_upload(&pool, None, CIRCLE, info("a"), rx, &AttachmentLimits::default())
            .await
            .unwrap();
        writer.await.unwrap();
        assert_eq!(pending.manifest.chunk_count, 2);
        link_upload(&pool, None, &pending, "env", "alice").await.unwrap();
        let att = get_attachment(&pool, None, CIRCLE, "env").await.unwrap().unwrap();
        assert!(read_all(&pool, None, &att).await == data);
    }

    #[tokio::test]
    async fn tampered_or_moved_chunks_are_rejected() {
        let pool = pool_with_circle().await;
        let a = sent(&pool, None, "a", &sample_file(2 * LARGE)).await;
        let b = sent(&pool, None, "b", &sample_file(2 * LARGE)).await;
        let chunk = read_chunk(&pool, None, &a, 0).await.unwrap().unwrap();

        // The manifest's hash catches each of these
        let mut tampered = chunk.clone();
        tampered[9] ^= 1;
        let m = &a.manifest;
        assert_eq!(m.decrypt_chunk(CIRCLE, 0, &tampered), Err("attachment chunk hash mismatch"));
        assert_eq!(m.decrypt_chunk(CIRCLE, 1, &chunk), Err("attachment chunk hash mismatch"));
        assert_eq!(b.manifest.verify_chunk(0, &chunk), Err("attachment chunk hash mismatch"));
        assert_eq!(m.verify_chunk(2, &chunk), Err("attachment chunk index out of range"));
        assert_eq!(m.verify_chunk(0, &chunk[1..]), Err("attachment chunk has the wrong length"));

        // So does the cipher on its own, even under the same key
        let key = m.key().unwrap();
        let id = m.attachment_id.as_str();
        assert!(decrypt_padded_chunk(&key, CIRCLE, id, 0, &chunk).is_ok());
        assert!(decrypt_padded_chunk(&key, CIRCLE, id, 0, &tampered).is_err());
        assert!(decrypt_padded_chunk(&key, CIRCLE, id, 1, &chunk).is_err());
        assert!(decrypt_padded_chunk(&key, "c2", id, 0, &chunk).is_err());
        assert!(decrypt_padded_chunk(&key, CIRCLE, &b.manifest.attachment_id, 0, &chunk).is_err());
        let other_key = b.manifest.key().unwrap();
        assert!(decrypt_padded_chunk(&other_key, CIRCLE, id, 0, &chunk).is_err());

        // Moving the nonce along with the chunk still fails, because the index is in the AAD
        let moved = ChaCha20Poly1305::new(Key::from_slice(&*key)).decrypt(
            &chunk_nonce(0),
            Payload { msg: &chunk, aad: &chunk_aad(CIRCLE, id, 1) },
        );
        assert!(moved.is_err());

        // A wrong whole-file hash is detected
        let mut wrong = a.clone();
        wrong.manifest.file_hash = "00".repeat(32);
        let err = verify_file(&pool, None, &wrong).await.unwrap_err();
        assert_eq!(err, "attachment file hash mismatch");
    }

    #[test]
    fn nonzero_padding_is_rejected() {
        let mut padded = vec![0u8; SMALL];
        padded[..2].copy_from_slice(b"hi");
        let mut manifest = sample_manifest();
        manifest.size = 2;
        let mut check = |padded: &[u8]| {
            let key = manifest.key().unwrap();
            let enc = encrypt_padded_chunk(&key, CIRCLE, &manifest.attachment_id, 0, padded).unwrap();
            manifest.chunk_hashes = BASE64_STANDARD.encode(blake3::hash(&enc).as_bytes());
            manifest.decrypt_chunk(CIRCLE, 0, &enc)
        };
        assert_eq!(check(&padded).unwrap(), b"hi");
        padded[SMALL - 1] = 1;
        assert!(check(&padded).is_err());
    }

    #[tokio::test]
    async fn storing_reading_and_deleting_attachments() {
        let pool = pool_with_circle().await;
        let data = sample_file(2 * LARGE + 1);
        let own = sent(&pool, None, "own", &data).await;
        let att = received(&pool, "theirs", &own).await;
        assert_eq!((att.state, att.purpose), (TransferState::Remote, Purpose::None));
        assert_eq!(missing_chunks(&pool, &att).await.unwrap(), [0, 1, 2]);

        let mut chunks = Vec::new();
        for i in 0..3 {
            chunks.push(read_chunk(&pool, None, &own, i).await.unwrap().unwrap());
        }
        // Nothing is stored until a download is open
        assert!(store_received_chunk(&pool, None, &att, 0, &chunks[0]).await.is_err());
        reserve_download(&pool, &att, &AttachmentLimits::default()).await.unwrap();
        store_received_chunk(&pool, None, &att, 1, &chunks[1]).await.unwrap();
        store_received_chunk(&pool, None, &att, 1, &chunks[1]).await.unwrap(); // repeat is harmless
        assert!(store_received_chunk(&pool, None, &att, 0, &chunks[1]).await.is_err());
        assert_eq!(missing_chunks(&pool, &att).await.unwrap(), [0, 2]);
        assert_eq!(read_chunk(&pool, None, &att, 0).await.unwrap(), None);
        assert!(verify_file(&pool, None, &att).await.is_err());
        for i in [0, 2] {
            store_received_chunk(&pool, None, &att, i, &chunks[i as usize]).await.unwrap();
        }
        assert!(missing_chunks(&pool, &att).await.unwrap().is_empty());
        verify_file(&pool, None, &att).await.unwrap();

        // Deleting the data keeps the manifest and leaves the other attachment alone
        delete_attachment_data(&pool, att.local_id).await.unwrap();
        let deleted = get_attachment(&pool, None, CIRCLE, "theirs").await.unwrap().unwrap();
        assert_eq!((deleted.state, deleted.purpose), (TransferState::Deleted, Purpose::None));
        assert_eq!(deleted.manifest, att.manifest);
        assert_eq!(missing_chunks(&pool, &att).await.unwrap(), [0, 1, 2]);
        assert_eq!(count(&pool, "circle_attachment_chunks").await, 3);
        reserve_download(&pool, &att, &AttachmentLimits::default()).await.unwrap();

        // Deleting the attachment removes both, and so does deleting its Circle
        delete_attachment(&pool, own.local_id).await.unwrap();
        assert!(get_attachment(&pool, None, CIRCLE, "own").await.unwrap().is_none());
        assert_eq!(count(&pool, "circle_attachment_chunks").await, 0);
        sent(&pool, None, "again", b"x").await;
        sqlx::query("DELETE FROM circles").execute(&pool).await.unwrap();
        assert_eq!(count(&pool, "circle_attachments").await, 0);
        assert_eq!(count(&pool, "circle_attachment_chunks").await, 0);
    }

    #[tokio::test]
    async fn init_twice_keeps_attachments_and_startup_deletes_unfinished_uploads() {
        let pool = pool_with_circle().await;
        let data = sample_file(100);
        let att = sent(&pool, None, "env", &data).await;
        let unfinished = upload(&pool, None, b"never sent").await;
        assert_eq!(count(&pool, "circle_attachments").await, 2);

        init_circle_tables(&pool).await.unwrap();
        delete_unfinished_uploads(&pool).await.unwrap();
        assert_eq!(count(&pool, "circle_attachments").await, 1);
        assert_eq!(count(&pool, "circle_attachment_chunks").await, 1);
        assert_eq!(read_all(&pool, None, &att).await, data);

        // The deleted upload can no longer be sent, and its ID is not reused
        assert!(link_upload(&pool, None, &unfinished, "late", "alice").await.is_err());
        assert!(upload(&pool, None, b"new").await.local_id > unfinished.local_id);
    }

    #[tokio::test]
    async fn sealed_rows_cannot_be_swapped_tampered_with_or_opened_with_another_key() {
        let pool = pool_with_circle().await;
        let vault = test_vault(Some("passphrase"));
        let v = Some(&vault);
        let a = sent(&pool, v, "a", &sample_file(2 * LARGE)).await;
        let b = sent(&pool, v, "b", &sample_file(2 * LARGE)).await;

        let raw = |local_id: i64, index: u32| {
            sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT data FROM circle_attachment_chunks WHERE local_id = ? AND chunk_index = ?",
            )
            .bind(local_id)
            .bind(index)
            .fetch_one(&pool)
        };
        let original = raw(a.local_id, 0).await.unwrap();
        assert!(Vault::is_sealed_db_blob(&original));
        assert_eq!(original.len() as i64, LARGE as i64 + STORED_CHUNK_OVERHEAD);

        let mut tampered = original.clone();
        *tampered.last_mut().unwrap() ^= 1;
        for bad in [raw(a.local_id, 1).await.unwrap(), raw(b.local_id, 0).await.unwrap(), tampered] {
            sqlx::query("UPDATE circle_attachment_chunks SET data = ? WHERE local_id = ? AND chunk_index = 0")
                .bind(bad)
                .bind(a.local_id)
                .execute(&pool)
                .await
                .unwrap();
            assert!(read_chunk(&pool, v, &a, 0).await.unwrap_err().contains("decryption failed"));
        }

        // Wrong passphrase, no passphrase, and no vault at all
        let wrong = test_vault(Some("wrong"));
        let locked = test_vault(None);
        for other in [Some(&wrong), Some(&locked), None] {
            assert!(read_chunk(&pool, other, &b, 0).await.is_err());
            assert!(get_attachment(&pool, other, CIRCLE, "b").await.is_err());
        }

        // Manifests cannot be swapped between rows either
        sqlx::query("UPDATE circle_attachments SET meta_sealed = (SELECT meta_sealed FROM circle_attachments WHERE local_id = ?) WHERE local_id = ?")
            .bind(b.local_id)
            .bind(a.local_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(get_attachment(&pool, v, CIRCLE, "a").await.is_err());
    }

    #[test]
    fn default_limits_allow_exactly_100_mib() {
        let limits = AttachmentLimits::default();
        assert_eq!(limits.circle_cap_bytes, 1 << 30);
        assert!(limits.check_file_size(0).is_err());
        assert!(limits.check_file_size(1).is_ok());
        assert!(limits.check_file_size(100 * 1024 * 1024).is_ok());
        assert!(limits.check_file_size(100 * 1024 * 1024 + 1).is_err());

        // A higher setting cannot exceed what other nodes accept
        let raised = AttachmentLimits { max_file_bytes: u64::MAX, ..limits };
        assert!(raised.check_file_size(MAX_FILE_BYTES + 1).is_err());
    }

    #[tokio::test]
    async fn oversize_empty_and_failing_uploads_leave_nothing_behind() {
        let pool = pool_with_circle().await;
        let limits = AttachmentLimits { max_file_bytes: LARGE as u64 + 10, ..Default::default() };
        let data = sample_file(LARGE + 11);
        let ok = store_upload(&pool, None, CIRCLE, info("a"), &data[1..], &limits).await.unwrap();
        discard_upload(&pool, ok.local_id).await.unwrap();

        // An endless input stops at the limit instead of being read to the end
        let endless = store_upload(&pool, None, CIRCLE, info("a"), tokio::io::repeat(7), &limits);
        assert!(matches!(endless.await, Err(UploadError::TooLarge(_))));
        let err = store_upload(&pool, None, CIRCLE, info("a"), &data[..], &limits).await.unwrap_err();
        assert!(matches!(err, UploadError::TooLarge(_)), "{err}");
        let err = store_upload(&pool, None, CIRCLE, info("a"), &b""[..], &limits).await.unwrap_err();
        assert_eq!(err.to_string(), "file is empty");

        let caption = "x".repeat(MAX_CAPTION_BYTES + 1);
        let long = UploadInfo { caption: &caption, ..info("a") };
        assert!(store_upload(&pool, None, CIRCLE, long, &data[..5], &limits).await.is_err());
        assert!(store_upload(&pool, None, "no such circle", info("a"), &data[..5], &limits).await.is_err());

        let broken = disconnecting_reader(&data[..LARGE + 5]);
        let err = store_upload(&pool, None, CIRCLE, info("a"), broken, &limits).await.unwrap_err();
        assert!(matches!(err, UploadError::Read(_)), "{err}");

        assert_eq!(count(&pool, "circle_attachments").await, 0);
        assert_eq!(count(&pool, "circle_attachment_chunks").await, 0);
    }

    /// Yields `data` and then an I/O error, like a browser that disconnects.
    fn disconnecting_reader(data: &[u8]) -> impl AsyncRead + Unpin + '_ {
        struct Fails;
        impl AsyncRead for Fails {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
            }
        }
        data.chain(Fails)
    }

    #[tokio::test]
    async fn circle_cap_counts_stored_chunks_and_open_downloads() {
        let pool = pool_with_circle().await;
        let vault = test_vault(Some("passphrase"));
        let v = Some(&vault);
        let stored_chunk = SMALL as i64 + STORED_CHUNK_OVERHEAD;
        // Room for exactly three small chunks
        let limits = AttachmentLimits {
            circle_cap_bytes: 3 * stored_chunk as u64,
            ..Default::default()
        };
        let usage = |stored: i64, reserved: i64| CircleUsage {
            stored: stored * stored_chunk,
            reserved: reserved * stored_chunk,
        };

        let own = sent(&pool, v, "own", b"one").await;
        assert_eq!(circle_usage(&pool, CIRCLE).await.unwrap(), usage(1, 0));

        // A manifest alone takes no space; an open download reserves what it still needs
        let first = received(&pool, "first", &own).await;
        let second = received(&pool, "second", &own).await;
        let third = received(&pool, "third", &own).await;
        assert_eq!(circle_usage(&pool, CIRCLE).await.unwrap(), usage(1, 0));
        reserve_download(&pool, &first, &limits).await.unwrap();
        assert_eq!(circle_usage(&pool, CIRCLE).await.unwrap(), usage(1, 1));
        let chunk = read_chunk(&pool, v, &own, 0).await.unwrap().unwrap();
        store_received_chunk(&pool, v, &first, 0, &chunk).await.unwrap();
        assert_eq!(circle_usage(&pool, CIRCLE).await.unwrap(), usage(2, 0));
        reserve_download(&pool, &second, &limits).await.unwrap();
        assert_eq!(circle_usage(&pool, CIRCLE).await.unwrap(), usage(2, 1));

        // Full: neither a download nor an upload fits, and the refused upload is cleaned up
        let err = reserve_download(&pool, &third, &limits).await.unwrap_err();
        assert!(err.contains("storage limit"), "{err}");
        let err = reserve_download(&pool, &second, &limits).await.unwrap_err();
        assert!(err.contains("in progress"), "{err}");
        let try_upload = |circle| store_upload(&pool, v, circle, info("a"), &b"four"[..], &limits);
        let err = try_upload(CIRCLE).await.unwrap_err();
        assert!(matches!(err, UploadError::StorageFull(_)), "{err}");
        assert!(err.to_string().contains("storage limit"), "{err}");
        assert_eq!(count(&pool, "circle_attachments").await, 4);
        assert_eq!(circle_usage(&pool, CIRCLE).await.unwrap(), usage(2, 1));

        // Each Circle has its own cap, and relay chunks do not count
        try_upload("c2").await.unwrap();
        sqlx::query("UPDATE circle_attachments SET purpose = 'relay' WHERE local_id = ?")
            .bind(first.local_id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(circle_usage(&pool, CIRCLE).await.unwrap(), usage(1, 1));

        // Deleting frees space
        delete_attachment_data(&pool, second.local_id).await.unwrap();
        delete_attachment_data(&pool, own.local_id).await.unwrap();
        assert_eq!(circle_usage(&pool, CIRCLE).await.unwrap(), usage(0, 0));
        try_upload(CIRCLE).await.unwrap();
    }

    pub(crate) fn sample_manifest() -> AttachmentManifest {
        AttachmentManifest {
            attachment_id: "ab".repeat(32),
            file_key: BASE64_STANDARD.encode([3u8; 32]),
            cipher: CIPHER_NAME.into(),
            size: 1000,
            mime: "image/png".into(),
            name: "cat.png".into(),
            caption: None,
            chunk_size: SMALL_CHUNK_BYTES,
            chunk_count: 1,
            chunk_hashes: BASE64_STANDARD.encode([4u8; 32]),
            file_hash: "cd".repeat(32),
        }
    }

    /// Payload bodies that must be rejected, each a small change to a valid manifest.
    pub(crate) fn invalid_manifest_bodies() -> Vec<serde_json::Value> {
        use serde_json::json;
        let b64 = |len: usize| BASE64_STANDARD.encode(vec![0u8; len]);
        let mut bodies: Vec<_> = [
            ("attachment_id", json!("ab".repeat(31))),
            ("attachment_id", json!("AB".repeat(32))),
            ("file_key", json!(b64(31))),
            ("file_key", json!(b64(33))),
            ("file_key", json!("not base64!")),
            ("cipher", json!("none")),
            ("size", json!(0)),
            ("size", json!(-1)),
            ("size", json!(1.5)),
            ("size", json!(SMALL + 1)), // needs two chunks
            ("size", json!(MAX_FILE_BYTES + 1)),
            ("size", json!(u64::MAX)),
            ("chunk_size", json!(0)),
            ("chunk_size", json!(1000)),
            ("chunk_count", json!(0)),
            ("chunk_count", json!(2)),
            ("chunk_count", json!(1u64 << 32)),
            ("chunk_hashes", json!("")),
            ("chunk_hashes", json!(b64(31))),
            ("chunk_hashes", json!(b64(64))),
            ("file_hash", json!("cd".repeat(33))),
            ("name", json!("")),
            ("name", json!("n".repeat(MAX_NAME_BYTES + 1))),
            ("mime", json!("")),
            ("mime", json!("text/html\r\nX: y")),
            ("mime", json!("m".repeat(MAX_MIME_BYTES + 1))),
            ("caption", json!("c".repeat(MAX_CAPTION_BYTES + 1))),
        ]
        .into_iter()
        .map(|(field, value)| {
            let mut body = serde_json::to_value(sample_manifest()).unwrap();
            body[field] = value;
            body
        })
        .collect();

        // One byte over the limit, with everything else consistent
        let mut too_big = sample_manifest();
        too_big.size = MAX_FILE_BYTES + 1;
        too_big.chunk_size = LARGE_CHUNK_BYTES;
        too_big.chunk_count = 201;
        too_big.chunk_hashes = b64(201 * HASH_LEN);
        bodies.push(serde_json::to_value(too_big).unwrap());

        let mut no_key = serde_json::to_value(sample_manifest()).unwrap();
        no_key.as_object_mut().unwrap().remove("file_key");
        bodies.extend([no_key, json!(null), json!([]), json!("text")]);
        bodies
    }

    #[test]
    fn manifest_validation_accepts_good_and_rejects_bad_manifests() {
        let payload = |body: serde_json::Value| InnerPayload {
            payload_type: ATTACHMENT_PAYLOAD_TYPE.into(),
            body,
        };
        let good = sample_manifest();
        let mut largest = sample_manifest();
        largest.size = MAX_FILE_BYTES;
        largest.chunk_size = LARGE_CHUNK_BYTES;
        largest.chunk_count = 200;
        largest.chunk_hashes = BASE64_STANDARD.encode([4u8; 200 * HASH_LEN]);
        for m in [&good, &largest] {
            let parsed = AttachmentManifest::from_payload(&payload(serde_json::to_value(m).unwrap()));
            assert_eq!(parsed.unwrap().as_ref(), Some(m));
        }

        for body in invalid_manifest_bodies() {
            let result = AttachmentManifest::from_payload(&payload(body.clone()));
            assert!(result.is_err(), "accepted {body}");
        }

        // Another payload type is not an error, and a hostile name is cleaned
        let other = InnerPayload { payload_type: "poll/v1".into(), body: serde_json::Value::Null };
        assert_eq!(AttachmentManifest::from_payload(&other), Ok(None));
        let mut hostile = sample_manifest();
        hostile.name = "../../etc/\u{202E}gpj.exe".into();
        let parsed = AttachmentManifest::from_payload(&payload(serde_json::to_value(hostile).unwrap()));
        assert_eq!(parsed.unwrap().unwrap().name, "gpj.exe");

        assert!(!format!("{good:?}").contains(&good.file_key));
        assert_eq!(
            good.fallback_text(),
            "📎 cat.png (1000 bytes). Update Hearth to open this attachment."
        );
        assert_eq!(format_size(50_541_363), "48.2 MB");
    }

    #[test]
    fn filenames_are_sanitized() {
        for (raw, expected) in [
            ("garden tour.mp4", "garden tour.mp4"),
            ("/etc/passwd", "passwd"),
            ("..\\..\\C:\\boot.ini", "boot.ini"),
            ("a/b\\", "attachment"),
            ("", "attachment"),
            ("...", "attachment"),
            (".bashrc", "bashrc"),
            ("notes.txt. . ", "notes.txt"),
            ("a\0b\r\nc\u{7F}.txt", "abc.txt"),
            ("invoice\u{202E}gpj.exe", "invoicegpj.exe"),
            ("\u{2066}x\u{2069}\u{200F}.png", "x.png"),
            ("con", "_con"),
            ("LPT1.txt", "_LPT1.txt"),
            ("COM0.txt", "COM0.txt"),
            ("console.log", "console.log"),
            ("семья 👨‍👩‍👧.jpg", "семья 👨‍👩‍👧.jpg"),
        ] {
            assert_eq!(sanitize_filename(raw), expected, "{raw:?}");
        }

        for raw in [
            format!("{}.jpeg", "é".repeat(200)),
            format!("a{}.jpeg", "👨".repeat(200)),
            format!("aux.{}.jpeg", "x".repeat(200)),
        ] {
            let name = sanitize_filename(&raw);
            assert!(name.len() <= MAX_NAME_BYTES && name.len() > MAX_NAME_BYTES - 4, "{name}");
            assert!(name.ends_with(".jpeg"), "{name}");
            assert_eq!(sanitize_filename(&name), name);
        }
        assert_eq!(sanitize_filename(&"x".repeat(500)).len(), MAX_NAME_BYTES);
    }
}
