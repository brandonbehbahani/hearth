//! Moving attachment chunks between members: the P2P endpoints and the worker that calls them.
//! Design: `docs/design/media-sharing.md` section 6.
//!
//! In dark mode only an invitee can connect to their inviter, so the side that can connect does
//! all the work. It sends its wants and learns the peer's (`wants`), fetches what it is missing
//! (`pull`), and delivers what the peer is missing (`push`). A member who gets a want for a file
//! they do not have asks their own neighbours for it and holds the chunks for a while, which is
//! how two invitees of one inviter exchange files.
//!
//! The engine lock is held only to sign and to read MLS membership, never during a request.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::{
    body::{to_bytes, Bytes},
    extract::{Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use base64::prelude::*;
use ed25519_dalek::{Signature, Signer as _, SigningKey};
use rand::{Rng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sqlx::SqlitePool;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinHandle;

use crate::attachments::{
    self, Purpose, StoredAttachment, TransferState, LARGE_CHUNK_BYTES, RELAY_STORAGE_CAP_BYTES,
    TAG_LEN,
};
use crate::circles::{CircleEngine, PADDING_BUCKETS};
use crate::peer_http::{PeerAddr, PeerRequest, PeerResponse, PeerTransport};
use crate::vault::Vault;
use crate::{decode_hex_64, parse_verifying_key, push_len_prefixed};

pub const WANTS_PATH: &str = "/api/v1/circle/attachment/wants";
pub const PULL_PATH: &str = "/api/v1/circle/attachment/pull";
pub const PUSH_PATH: &str = "/api/v1/circle/attachment/push";

const WANTS_SIG_DOMAIN: &[u8] = b"hearth-attachment-wants-v1\0";
const WANTS_RESP_SIG_DOMAIN: &[u8] = b"hearth-attachment-wants-resp-v1\0";
const PULL_SIG_DOMAIN: &[u8] = b"hearth-attachment-pull-v1\0";
const PUSH_SIG_DOMAIN: &[u8] = b"hearth-attachment-push-v1\0";

/// Most wants in one message.
const MAX_WANTS: usize = 32;
/// 32 wants and 32 statuses take about 11 KB, so messages end up in the 16 KiB bucket at most.
const MAX_WANTS_BYTES: usize = 64 * 1024;
const MAX_PULL_REQUEST_BYTES: usize = 4 * 1024;
const MAX_FRAME_HEADER_BYTES: usize = 4 * 1024;
const MAX_FRAME_BYTES: usize = 4 + MAX_FRAME_HEADER_BYTES + LARGE_CHUNK_BYTES as usize + TAG_LEN;
const MAX_PUSH_REPLY_BYTES: usize = 1024;

/// How far a request's `issued_at` may be from our clock.
const FRESHNESS_SECS: u64 = 10 * 60;
/// How long a peer may take to send us a request body.
const BODY_TIMEOUT: Duration = Duration::from_secs(120);
const WANTS_TIMEOUT: Duration = Duration::from_secs(90);
const CHUNK_TIMEOUT: Duration = Duration::from_secs(180);

const MAX_TRANSFERS: usize = 2;
const CHUNKS_PER_EXCHANGE: usize = 32;
/// Bad chunks from one peer for one file before we stop using that peer for it.
const MAX_BAD_CHUNKS: u32 = 3;
const MAX_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// When to ask a node again that does not know these routes.
const UNSUPPORTED_RETRY: Duration = Duration::from_secs(60 * 60);

/// Off if `HEARTH_ATTACHMENT_RELAY` is `0`, `false`, or `off`.
pub fn relay_enabled() -> bool {
    match std::env::var("HEARTH_ATTACHMENT_RELAY") {
        Ok(v) => !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off"),
        Err(_) => true,
    }
}

// --- Messages ---

/// A message signed with a node's Ed25519 identity key. `canonical_bytes` must cover every field
/// except the signature.
pub trait SignedMessage: Sized {
    fn canonical_bytes(&self) -> Vec<u8>;
    fn signature(&self) -> &str;
    fn set_signature(&mut self, signature: String);

    fn sign(mut self, signing_key: &SigningKey) -> Self {
        let signature = signing_key.sign(&self.canonical_bytes()).to_bytes();
        self.set_signature(hex::encode(signature));
        self
    }

    fn verify(&self, signing_pk_hex: &str) -> Result<(), &'static str> {
        let key = parse_verifying_key(signing_pk_hex)?;
        let signature = decode_hex_64(self.signature()).ok_or("invalid signature encoding")?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| "signature verification failed")
    }
}

/// The fields every request is authorized by.
struct RequestIdentity<'a> {
    circle_id: &'a str,
    sender_peer_id: &'a str,
    recipient_peer_id: &'a str,
    issued_at: i64,
}

trait SignedRequest: SignedMessage {
    fn identity(&self) -> RequestIdentity<'_>;
}

macro_rules! signature_accessors {
    () => {
        fn signature(&self) -> &str {
            &self.signature
        }
        fn set_signature(&mut self, signature: String) {
            self.signature = signature;
        }
    };
}

macro_rules! signed_request {
    ($type:ty) => {
        impl SignedRequest for $type {
            fn identity(&self) -> RequestIdentity<'_> {
                RequestIdentity {
                    circle_id: &self.circle_id,
                    sender_peer_id: &self.sender_peer_id,
                    recipient_peer_id: &self.recipient_peer_id,
                    issued_at: self.issued_at,
                }
            }
        }
    };
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AttachmentWant {
    pub manifest_envelope_id: String,
    /// See [`encode_bitmap`].
    pub missing: String,
    /// How many more members may pass this want on. 0: do not fetch it for me.
    pub hops_left: u8,
}

/// "Here is what I want. What do you want from me?"
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AttachmentWantsRequest {
    pub circle_id: String,
    pub sender_peer_id: String,
    /// Stops a member from passing a request it received on to another member.
    pub recipient_peer_id: String,
    /// 16 random bytes, hex. The signed response repeats it.
    pub nonce: String,
    pub issued_at: i64,
    pub wants: Vec<AttachmentWant>,
    pub padding: String,
    pub signature: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WantStatus {
    /// The responder has at least one of the missing chunks.
    Ready,
    Pending,
    /// The responder does not have the file and does not hold files for others.
    Declined,
}

impl WantStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Pending => "pending",
            Self::Declined => "declined",
        }
    }
}

/// The answer to one [`AttachmentWant`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AttachmentStatus {
    pub manifest_envelope_id: String,
    pub status: WantStatus,
    /// Which of the missing chunks the responder has. Empty unless `ready`.
    pub held: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AttachmentWantsResponse {
    pub circle_id: String,
    pub responder_peer_id: String,
    pub nonce: String,
    /// What the responder wants from the sender of the request.
    pub wants: Vec<AttachmentWant>,
    pub status: Vec<AttachmentStatus>,
    pub padding: String,
    pub signature: String,
}

/// Ask for one chunk. The answer is a frame with a [`PullReply`].
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AttachmentPullRequest {
    pub circle_id: String,
    pub sender_peer_id: String,
    pub recipient_peer_id: String,
    pub manifest_envelope_id: String,
    pub chunk_index: u32,
    pub issued_at: i64,
    pub signature: String,
}

/// Header of the frame that delivers one chunk. `chunk_hash` ties the signature to the chunk.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AttachmentPushHeader {
    pub circle_id: String,
    pub sender_peer_id: String,
    pub recipient_peer_id: String,
    pub manifest_envelope_id: String,
    pub chunk_index: u32,
    pub chunk_hash: String,
    pub issued_at: i64,
    pub signature: String,
}

/// `pending` comes without a chunk. Not signed: the receiver checks chunks against the manifest.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PullReply {
    pub status: WantStatus,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PushStatus {
    Stored,
    /// Another member delivered it first.
    Duplicate,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PushReply {
    pub status: PushStatus,
}

fn push_wants(buf: &mut Vec<u8>, wants: &[AttachmentWant]) {
    buf.extend_from_slice(&(wants.len() as u32).to_be_bytes());
    for want in wants {
        push_len_prefixed(buf, want.manifest_envelope_id.as_bytes());
        push_len_prefixed(buf, want.missing.as_bytes());
        buf.push(want.hops_left);
    }
}

impl SignedMessage for AttachmentWantsRequest {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = WANTS_SIG_DOMAIN.to_vec();
        push_len_prefixed(&mut buf, self.circle_id.as_bytes());
        push_len_prefixed(&mut buf, self.sender_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.recipient_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.nonce.as_bytes());
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        push_wants(&mut buf, &self.wants);
        push_len_prefixed(&mut buf, self.padding.as_bytes());
        buf
    }
    signature_accessors!();
}

impl SignedMessage for AttachmentWantsResponse {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = WANTS_RESP_SIG_DOMAIN.to_vec();
        push_len_prefixed(&mut buf, self.circle_id.as_bytes());
        push_len_prefixed(&mut buf, self.responder_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.nonce.as_bytes());
        push_wants(&mut buf, &self.wants);
        buf.extend_from_slice(&(self.status.len() as u32).to_be_bytes());
        for status in &self.status {
            push_len_prefixed(&mut buf, status.manifest_envelope_id.as_bytes());
            push_len_prefixed(&mut buf, status.status.as_str().as_bytes());
            push_len_prefixed(&mut buf, status.held.as_bytes());
        }
        push_len_prefixed(&mut buf, self.padding.as_bytes());
        buf
    }
    signature_accessors!();
}

impl SignedMessage for AttachmentPullRequest {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = PULL_SIG_DOMAIN.to_vec();
        push_len_prefixed(&mut buf, self.circle_id.as_bytes());
        push_len_prefixed(&mut buf, self.sender_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.recipient_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.manifest_envelope_id.as_bytes());
        buf.extend_from_slice(&self.chunk_index.to_be_bytes());
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        buf
    }
    signature_accessors!();
}

impl SignedMessage for AttachmentPushHeader {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = PUSH_SIG_DOMAIN.to_vec();
        push_len_prefixed(&mut buf, self.circle_id.as_bytes());
        push_len_prefixed(&mut buf, self.sender_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.recipient_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.manifest_envelope_id.as_bytes());
        buf.extend_from_slice(&self.chunk_index.to_be_bytes());
        push_len_prefixed(&mut buf, self.chunk_hash.as_bytes());
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        buf
    }
    signature_accessors!();
}

signed_request!(AttachmentWantsRequest);
signed_request!(AttachmentPullRequest);
signed_request!(AttachmentPushHeader);

/// Padding that brings the signed message's JSON to a `PADDING_BUCKETS` size, so its length does
/// not show how many files are wanted. Call it with every other field filled in.
fn wants_padding(unsigned: &impl Serialize) -> String {
    const SIGNATURE_LEN: usize = 128;
    let len = serde_json::to_vec(unsigned).map_or(0, |json| json.len()) + SIGNATURE_LEN;
    let bucket = PADDING_BUCKETS.into_iter().find(|&b| b >= len).unwrap_or(len);
    "0".repeat(bucket - len)
}

/// Base64 of one bit per chunk: chunk `i` is bit `i % 8`, counted from the lowest, of byte `i / 8`.
fn encode_bitmap(indexes: &[u32], chunk_count: u32) -> String {
    let mut bytes = vec![0u8; chunk_count.div_ceil(8) as usize];
    for &i in indexes {
        bytes[i as usize / 8] |= 1 << (i % 8);
    }
    BASE64_STANDARD.encode(bytes)
}

/// The indexes in a bitmap, in order. `None` if it is not exactly one bit per chunk.
fn decode_bitmap(bitmap: &str, chunk_count: u32) -> Option<Vec<u32>> {
    let bytes = BASE64_STANDARD.decode(bitmap).ok()?;
    if bytes.len() != chunk_count.div_ceil(8) as usize {
        return None;
    }
    let indexes: Vec<u32> = (0..bytes.len() as u32 * 8)
        .filter(|&i| bytes[i as usize / 8] & (1 << (i % 8)) != 0)
        .collect();
    indexes.last().is_none_or(|&last| last < chunk_count).then_some(indexes)
}

// --- Binary frames ---

/// `u32` big-endian header length, JSON header, chunk bytes.
fn encode_frame(header: &impl Serialize, chunk: &[u8]) -> Result<Vec<u8>, String> {
    let header = serde_json::to_vec(header).map_err(|e| format!("serialize frame header: {e}"))?;
    let mut frame = Vec::with_capacity(4 + header.len() + chunk.len());
    push_len_prefixed(&mut frame, &header);
    frame.extend_from_slice(chunk);
    Ok(frame)
}

/// The header and the chunk, whose length the caller must check.
fn decode_frame<H: DeserializeOwned>(frame: &[u8]) -> Result<(H, &[u8]), &'static str> {
    let (len, rest) = frame.split_first_chunk::<4>().ok_or("frame is too short")?;
    let len = u32::from_be_bytes(*len) as usize;
    if len > MAX_FRAME_HEADER_BYTES {
        return Err("frame header is too long");
    }
    if len > rest.len() {
        return Err("frame is shorter than its header");
    }
    let (header, chunk) = rest.split_at(len);
    let header = serde_json::from_slice(header).map_err(|_| "malformed frame header")?;
    Ok((header, chunk))
}

// --- Shared state ---

#[derive(Clone, Debug)]
pub struct TransferConfig {
    pub relay_enabled: bool,
    pub relay_cap_bytes: u64,
    /// Time between the worker's rounds.
    pub interval: Duration,
    /// Chunks moved each way before wants are exchanged again and other transfers get a turn.
    pub chunks_per_exchange: usize,
}

impl TransferConfig {
    pub fn from_env(interval: Duration) -> Self {
        Self {
            relay_enabled: relay_enabled(),
            relay_cap_bytes: RELAY_STORAGE_CAP_BYTES,
            interval,
            chunks_per_exchange: CHUNKS_PER_EXCHANGE,
        }
    }
}

struct Backoff {
    failures: u32,
    until: Instant,
}

/// What the running transfers know. Lost at a restart, which only costs some repeated requests.
#[derive(Default)]
struct Live {
    /// Peers with a session in progress.
    busy: HashSet<PeerAddr>,
    /// Chunks being fetched, as `(local_id, index)`, so two sessions never fetch the same one.
    claimed: HashSet<(i64, u32)>,
    /// Bad chunks received, by `(local_id, peer_id)`.
    bad: HashMap<(i64, String), u32>,
    /// A peer that has all chunks we miss of `local_id`, and when it last showed that.
    sources: HashMap<i64, (String, Instant)>,
    backoff: HashMap<PeerAddr, Backoff>,
}

struct Shared {
    pool: SqlitePool,
    vault: Option<Arc<Vault>>,
    circle_engine: Arc<Mutex<CircleEngine>>,
    config: TransferConfig,
    transfers: Semaphore,
    live: StdMutex<Live>,
}

/// The endpoints and the worker of one node. Clones share their state.
#[derive(Clone)]
pub struct Transfers(Arc<Shared>);

/// Removes something from [`Live`] when a session ends, however it ends.
struct OnDrop<F: FnMut()>(F);

impl<F: FnMut()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}

/// What this node can do about one want.
struct ConsideredWant {
    att: Option<StoredAttachment>,
    status: WantStatus,
    /// Chunks the peer is missing and we have.
    held: Vec<u32>,
}

/// Why a request was refused.
#[derive(Debug)]
enum Refusal {
    /// Always the same answer, so that it does not show which check failed or what exists here.
    Forbidden(&'static str),
    BadRequest(&'static str),
    LengthRequired,
    TooLarge,
    Timeout,
    StorageFull,
    Internal(String),
}

impl From<String> for Refusal {
    fn from(e: String) -> Self {
        Self::Internal(e)
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match &self {
            Self::Forbidden(reason) => tracing::warn!("refused an attachment request: {reason}"),
            Self::BadRequest(reason) => tracing::debug!("bad attachment request: {reason}"),
            Self::Internal(e) => tracing::error!("attachment request failed: {e}"),
            _ => {}
        }
        match self {
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::LengthRequired => StatusCode::LENGTH_REQUIRED,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout => StatusCode::REQUEST_TIMEOUT,
            Self::StorageFull => StatusCode::INSUFFICIENT_STORAGE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
        .into_response()
    }
}

fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

impl Transfers {
    pub fn new(
        pool: SqlitePool,
        vault: Option<Arc<Vault>>,
        circle_engine: Arc<Mutex<CircleEngine>>,
        config: TransferConfig,
    ) -> Self {
        Self(Arc::new(Shared {
            pool,
            vault,
            circle_engine,
            config,
            transfers: Semaphore::new(MAX_TRANSFERS),
            live: StdMutex::default(),
        }))
    }

    fn pool(&self) -> &SqlitePool {
        &self.0.pool
    }

    fn vault(&self) -> Option<&Vault> {
        self.0.vault.as_deref()
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.0.live.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    async fn sign<T: SignedMessage>(&self, message: T) -> T {
        self.0.circle_engine.lock().await.sign(message)
    }

    /// Our own peer ID, and the signing key of `peer_id` if they are in the Circle's current MLS
    /// group. `circle_members` would not do: it misses changes made by other members (M2).
    async fn member_key(&self, circle_id: &str, peer_id: &str) -> (String, Option<String>) {
        let engine = self.0.circle_engine.lock().await;
        let key = engine
            .current_members(circle_id)
            .unwrap_or_default()
            .into_iter()
            .find(|member| member.peer_id == peer_id)
            .map(|member| member.ed25519_pk);
        (engine.peer_id().to_string(), key)
    }

    async fn attachment(&self, circle_id: &str, id: &str) -> Result<Option<StoredAttachment>, String> {
        attachments::get_attachment(self.pool(), self.vault(), circle_id, id).await
    }

    /// Checks that come before anything else about a request.
    async fn authorize(&self, request: &impl SignedRequest) -> Result<(), Refusal> {
        let id = request.identity();
        if id.issued_at.abs_diff(unix_now()) > FRESHNESS_SECS {
            return Err(Refusal::Forbidden("stale request"));
        }
        let (own_peer_id, key) = self.member_key(id.circle_id, id.sender_peer_id).await;
        let key = key.ok_or(Refusal::Forbidden("sender is not a member"))?;
        if id.recipient_peer_id != own_peer_id || id.sender_peer_id == own_peer_id {
            return Err(Refusal::Forbidden("request was made for another node"));
        }
        request.verify(&key).map_err(Refusal::Forbidden)
    }

    /// Our open wants, as `peer_id` should see them.
    async fn wants_for(
        &self,
        circle_id: &str,
        peer_id: &str,
    ) -> Result<Vec<(StoredAttachment, AttachmentWant)>, String> {
        let mut out = Vec::new();
        for want in attachments::open_wants(self.pool(), circle_id, peer_id, MAX_WANTS).await? {
            let Some(att) = self.attachment(circle_id, &want.manifest_envelope_id).await? else {
                continue;
            };
            let missing = attachments::missing_chunks(self.pool(), &att).await?;
            if missing.is_empty() || self.is_distrusted(att.local_id, peer_id) {
                continue;
            }
            let needs_room = (att.purpose, att.state) == (Purpose::Relay, TransferState::Queued);
            let cap = self.0.config.relay_cap_bytes;
            if needs_room && !attachments::relay_has_room(self.pool(), &att, cap, unix_now()).await? {
                continue;
            }
            // With the file available elsewhere, nobody else needs to fetch it for us
            let hops_left = if self.has_other_source(att.local_id, peer_id) { 0 } else { want.hops_left };
            let want = AttachmentWant {
                manifest_envelope_id: want.manifest_envelope_id,
                missing: encode_bitmap(&missing, att.manifest.chunk_count),
                hops_left,
            };
            out.push((att, want));
        }
        Ok(out)
    }

    /// See which chunks we can give `peer_id`, and note that they want this file.
    async fn consider_want(
        &self,
        circle_id: &str,
        peer_id: &str,
        want: &AttachmentWant,
    ) -> Result<ConsideredWant, Refusal> {
        let none = |status| ConsideredWant { att: None, status, held: Vec::new() };
        let Some(att) = self.attachment(circle_id, &want.manifest_envelope_id).await? else {
            // Its message may still be on the way
            return Ok(none(WantStatus::Pending));
        };
        let mut held = decode_bitmap(&want.missing, att.manifest.chunk_count)
            .ok_or(Refusal::BadRequest("invalid chunk bitmap"))?;
        if held.is_empty() {
            return Ok(none(WantStatus::Pending));
        }
        let missing_here = attachments::missing_chunks(self.pool(), &att).await?;
        held.retain(|index| missing_here.binary_search(index).is_err());

        let relays = self.0.config.relay_enabled;
        if relays && matches!(att.purpose, Purpose::None | Purpose::Relay) {
            let hops = want.hops_left;
            attachments::record_relay_want(self.pool(), att.local_id, peer_id, hops, unix_now()).await?;
        }
        let status = if !held.is_empty() {
            WantStatus::Ready
        } else if !relays && att.purpose == Purpose::None {
            WantStatus::Declined
        } else {
            WantStatus::Pending
        };
        Ok(ConsideredWant { att: Some(att), status, held })
    }

    /// Store a verified chunk, and finish the file if it was the last one.
    async fn store_chunk(&self, att: &StoredAttachment, index: u32, chunk: &[u8]) -> Result<(), String> {
        attachments::store_received_chunk(self.pool(), self.vault(), att, index, chunk).await?;
        self.finish(att).await
    }

    async fn finish(&self, att: &StoredAttachment) -> Result<(), String> {
        if attachments::finish_download(self.pool(), self.vault(), att).await? {
            tracing::info!("attachment {} is complete", att.manifest_envelope_id);
            let mut live = self.live();
            live.sources.remove(&att.local_id);
            live.bad.retain(|(local_id, _), _| *local_id != att.local_id);
        }
        Ok(())
    }

    async fn has_room(&self, att: &StoredAttachment) -> Result<bool, String> {
        if att.purpose != Purpose::Relay {
            return Ok(true); // reserved when the user asked for it
        }
        attachments::admit_relay(self.pool(), att, self.0.config.relay_cap_bytes, unix_now()).await
    }

    fn is_distrusted(&self, local_id: i64, peer_id: &str) -> bool {
        self.live().bad.get(&(local_id, peer_id.to_string())).is_some_and(|&n| n >= MAX_BAD_CHUNKS)
    }

    fn note_bad_chunk(&self, local_id: i64, peer_id: &str) {
        tracing::warn!("discarded a bad attachment chunk from {peer_id}");
        let mut live = self.live();
        *live.bad.entry((local_id, peer_id.to_string())).or_default() += 1;
        live.sources.remove(&local_id);
    }

    fn note_source(&self, local_id: i64, peer_id: &str) {
        self.live().sources.insert(local_id, (peer_id.to_string(), Instant::now()));
    }

    /// Whether a peer other than `peer_id` recently had everything we miss of this file.
    fn has_other_source(&self, local_id: i64, peer_id: &str) -> bool {
        let max_age = 2 * self.0.config.interval + CHUNK_TIMEOUT;
        self.live()
            .sources
            .get(&local_id)
            .is_some_and(|(source, seen)| source != peer_id && seen.elapsed() < max_age)
    }

    fn claim_chunk(&self, local_id: i64, index: u32) -> Option<OnDrop<impl FnMut()>> {
        if !self.live().claimed.insert((local_id, index)) {
            return None;
        }
        let this = self.clone();
        Some(OnDrop(move || {
            this.live().claimed.remove(&(local_id, index));
        }))
    }
}

// --- Endpoints ---

/// Routes for the P2P router. Each has its own body limit, below the router's.
pub fn router<S: Clone + Send + Sync + 'static>(transfers: Transfers) -> Router<S> {
    Router::new()
        .route(WANTS_PATH, post(wants_endpoint))
        .route(PULL_PATH, post(pull_endpoint))
        .route(PUSH_PATH, post(push_endpoint))
        .with_state(transfers)
}

/// Read a request body of at most `max` bytes. The length must be declared, so that an oversize
/// request is refused before its body is read.
async fn read_body(request: Request, max: usize) -> Result<Bytes, Refusal> {
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok())
        .ok_or(Refusal::LengthRequired)?;
    if declared > max as u64 {
        return Err(Refusal::TooLarge);
    }
    tokio::time::timeout(BODY_TIMEOUT, to_bytes(request.into_body(), max))
        .await
        .map_err(|_| Refusal::Timeout)?
        .map_err(|_| Refusal::BadRequest("the body could not be read"))
}

async fn read_json<T: DeserializeOwned>(request: Request, max: usize) -> Result<T, Refusal> {
    let body = read_body(request, max).await?;
    serde_json::from_slice(&body).map_err(|_| Refusal::BadRequest("malformed JSON"))
}

async fn wants_endpoint(
    State(transfers): State<Transfers>,
    request: Request,
) -> Result<Json<AttachmentWantsResponse>, Refusal> {
    let request: AttachmentWantsRequest = read_json(request, MAX_WANTS_BYTES).await?;
    transfers.handle_wants(&request).await.map(Json)
}

async fn pull_endpoint(
    State(transfers): State<Transfers>,
    request: Request,
) -> Result<Response, Refusal> {
    let request: AttachmentPullRequest = read_json(request, MAX_PULL_REQUEST_BYTES).await?;
    let chunk = transfers.handle_pull(&request).await?;
    let status = if chunk.is_some() { WantStatus::Ready } else { WantStatus::Pending };
    let frame = encode_frame(&PullReply { status }, &chunk.unwrap_or_default())?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], frame).into_response())
}

async fn push_endpoint(
    State(transfers): State<Transfers>,
    request: Request,
) -> Result<Json<PushReply>, Refusal> {
    let frame = read_body(request, MAX_FRAME_BYTES).await?;
    let (header, chunk) = decode_frame(&frame).map_err(Refusal::BadRequest)?;
    let status = transfers.handle_push(&header, chunk).await?;
    Ok(Json(PushReply { status }))
}

impl Transfers {
    async fn handle_wants(
        &self,
        request: &AttachmentWantsRequest,
    ) -> Result<AttachmentWantsResponse, Refusal> {
        self.authorize(request).await?;
        if request.wants.len() > MAX_WANTS {
            return Err(Refusal::BadRequest("too many wants"));
        }
        let (circle_id, peer_id) = (&request.circle_id, &request.sender_peer_id);
        let mut status = Vec::with_capacity(request.wants.len());
        for want in &request.wants {
            let considered = self.consider_want(circle_id, peer_id, want).await?;
            let held = match (&considered.att, considered.held.is_empty()) {
                (Some(att), false) => encode_bitmap(&considered.held, att.manifest.chunk_count),
                _ => String::new(),
            };
            status.push(AttachmentStatus {
                manifest_envelope_id: want.manifest_envelope_id.clone(),
                status: considered.status,
                held,
            });
        }
        let wants = self.wants_for(circle_id, peer_id).await?.into_iter().map(|(_, w)| w).collect();
        let mut response = AttachmentWantsResponse {
            circle_id: circle_id.clone(),
            responder_peer_id: request.recipient_peer_id.clone(),
            nonce: request.nonce.clone(),
            wants,
            status,
            padding: String::new(),
            signature: String::new(),
        };
        response.padding = wants_padding(&response);
        Ok(self.sign(response).await)
    }

    async fn handle_pull(&self, request: &AttachmentPullRequest) -> Result<Option<Vec<u8>>, Refusal> {
        self.authorize(request).await?;
        let att = self
            .attachment(&request.circle_id, &request.manifest_envelope_id)
            .await?
            .ok_or(Refusal::Forbidden("no such attachment in this Circle"))?;
        // An index out of range is simply a chunk we do not have
        Ok(attachments::read_chunk(self.pool(), self.vault(), &att, request.chunk_index).await?)
    }

    async fn handle_push(
        &self,
        header: &AttachmentPushHeader,
        chunk: &[u8],
    ) -> Result<PushStatus, Refusal> {
        self.authorize(header).await?;
        let att = self
            .attachment(&header.circle_id, &header.manifest_envelope_id)
            .await?
            .ok_or(Refusal::Forbidden("no such attachment in this Circle"))?;
        let (local_id, index, peer_id) = (att.local_id, header.chunk_index, &header.sender_peer_id);
        if !attachments::is_wanted_from(self.pool(), local_id, peer_id).await? {
            return Err(Refusal::Forbidden("nobody asked for this chunk"));
        }
        if self.is_distrusted(local_id, peer_id) {
            return Err(Refusal::Forbidden("too many bad chunks from this member"));
        }
        // Bytes that do not match the signed header were changed on the way, so the sender is not
        // to blame for them
        if hex::encode(blake3::hash(chunk).as_bytes()) != header.chunk_hash {
            return Err(Refusal::BadRequest("chunk does not match its header"));
        }
        if let Err(reason) = att.manifest.verify_chunk(index, chunk) {
            self.note_bad_chunk(local_id, peer_id);
            return Err(Refusal::BadRequest(reason));
        }
        if attachments::has_chunk(self.pool(), local_id, index).await? {
            return Ok(PushStatus::Duplicate);
        }
        if !self.has_room(&att).await? {
            return Err(Refusal::StorageFull);
        }
        self.store_chunk(&att, index, chunk).await?;
        Ok(PushStatus::Stored)
    }
}

// --- Worker ---

enum SessionError {
    /// The peer does not know these routes.
    Unsupported,
    /// The peer refused this Circle; others may still work.
    Refused(u16),
    Failed(String),
}

impl From<String> for SessionError {
    fn from(e: String) -> Self {
        Self::Failed(e)
    }
}

impl From<Refusal> for SessionError {
    fn from(refusal: Refusal) -> Self {
        Self::Failed(match refusal {
            Refusal::BadRequest(e) | Refusal::Forbidden(e) => e.into(),
            other => format!("{other:?}"),
        })
    }
}

fn json_body(message: &impl Serialize) -> Result<Vec<u8>, SessionError> {
    serde_json::to_vec(message).map_err(|e| SessionError::Failed(format!("serialize request: {e}")))
}

/// Start at a random place, so that several peers rarely deliver the same chunk.
fn rotate_randomly(indexes: &mut [u32]) {
    if !indexes.is_empty() {
        let mid = rand::thread_rng().gen_range(0..indexes.len());
        indexes.rotate_left(mid);
    }
}

impl Transfers {
    /// Run rounds until the program ends, in a task of its own so that text sync never waits.
    pub fn spawn_worker(&self, transport: Arc<dyn PeerTransport>) -> JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            if let Err(e) = attachments::touch_open_downloads(this.pool()).await {
                tracing::error!("attachment worker: {e}");
            }
            let mut ticks = tokio::time::interval(this.0.config.interval);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                // Sessions run on by themselves; the next round skips peers that are still busy
                this.run_round(&transport).await;
            }
        })
    }

    /// Clean up, then start one session with every member who may be reachable.
    pub async fn run_round(&self, transport: &Arc<dyn PeerTransport>) -> Vec<JoinHandle<()>> {
        if let Err(e) = self.maintain().await {
            tracing::error!("attachment maintenance: {e}");
        }
        let peers = match self.peers().await {
            Ok(peers) => peers,
            Err(e) => {
                tracing::error!("attachment worker: {e}");
                return Vec::new();
            }
        };
        let mut sessions = Vec::new();
        for (peer, circles) in peers {
            let start = {
                let mut live = self.live();
                let waiting = live.backoff.get(&peer).is_some_and(|b| Instant::now() < b.until);
                !waiting && live.busy.insert(peer.clone())
            };
            if start {
                let session = self.clone().run_session(transport.clone(), peer, circles);
                sessions.push(tokio::spawn(session));
            }
        }
        sessions
    }

    async fn maintain(&self) -> Result<(), String> {
        let now = unix_now();
        if self.0.config.relay_enabled {
            attachments::expire_relays(self.pool(), now).await?;
        } else {
            attachments::delete_all_relays(self.pool()).await?;
        }
        attachments::expire_stalled_downloads(self.pool(), now).await?;
        for (circle_id, id) in attachments::unfinished_downloads(self.pool()).await? {
            if let Some(att) = self.attachment(&circle_id, &id).await? {
                self.finish(&att).await?;
            }
        }
        Ok(())
    }

    /// The other current members of Circles that have attachments, with the Circles we share.
    async fn peers(&self) -> Result<BTreeMap<PeerAddr, Vec<String>>, String> {
        let mut peers: BTreeMap<PeerAddr, Vec<String>> = BTreeMap::new();
        for circle_id in attachments::circles_with_attachments(self.pool()).await? {
            let engine = self.0.circle_engine.lock().await;
            // No MLS group: this node lost its MLS store and has to be invited again
            for member in engine.current_members(&circle_id).unwrap_or_default() {
                if member.peer_id != engine.peer_id() {
                    let peer = PeerAddr {
                        peer_id: member.peer_id,
                        onion_address: member.onion_address,
                    };
                    peers.entry(peer).or_default().push(circle_id.clone());
                }
            }
        }
        Ok(peers)
    }

    /// Exchange wants and chunks with one peer until neither side makes progress.
    async fn run_session(self, transport: Arc<dyn PeerTransport>, peer: PeerAddr, circles: Vec<String>) {
        let _busy = OnDrop(|| {
            self.live().busy.remove(&peer);
        });
        let mut accepted = false;
        loop {
            let mut moved = 0;
            for circle_id in &circles {
                match self.exchange(&*transport, &peer, circle_id).await {
                    Ok(n) => {
                        accepted = true;
                        moved += n;
                    }
                    Err(SessionError::Refused(status)) => {
                        tracing::debug!("{} refused attachment sync: HTTP {status}", peer.onion_address);
                    }
                    Err(e) => return self.note_failure(&peer, e),
                }
            }
            if moved == 0 {
                break;
            }
        }
        if accepted {
            self.live().backoff.remove(&peer);
        } else {
            self.note_failure(&peer, SessionError::Refused(403));
        }
    }

    /// Wait longer after each failure. Most members cannot be reached in dark mode, and every
    /// attempt costs a Tor lookup.
    fn note_failure(&self, peer: &PeerAddr, error: SessionError) {
        let mut live = self.live();
        let backoff = live
            .backoff
            .entry(peer.clone())
            .or_insert(Backoff { failures: 0, until: Instant::now() });
        backoff.failures = backoff.failures.saturating_add(1);
        let (reason, delay) = match error {
            SessionError::Unsupported => ("not supported".to_string(), UNSUPPORTED_RETRY),
            error => {
                let reason = match error {
                    SessionError::Failed(e) => e,
                    _ => "refused".to_string(),
                };
                // Nothing after the first failure, so that a dropped connection resumes next round
                let factor = (1u32 << (backoff.failures - 1).min(10)) - 1;
                (reason, (self.0.config.interval * factor).min(MAX_BACKOFF))
            }
        };
        backoff.until = Instant::now() + delay;
        tracing::debug!("attachment sync with {} failed: {reason}", peer.onion_address);
    }

    /// One wants exchange, and up to `chunks_per_exchange` chunks each way. Returns how many
    /// chunks moved.
    async fn exchange(
        &self,
        transport: &dyn PeerTransport,
        peer: &PeerAddr,
        circle_id: &str,
    ) -> Result<usize, SessionError> {
        let (own_peer_id, key) = self.member_key(circle_id, &peer.peer_id).await;
        // Evicted since the round began
        let key = key.ok_or(SessionError::Refused(403))?;
        let own_wants = self.wants_for(circle_id, &peer.peer_id).await?;

        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut request = AttachmentWantsRequest {
            circle_id: circle_id.to_string(),
            sender_peer_id: own_peer_id.clone(),
            recipient_peer_id: peer.peer_id.clone(),
            nonce: hex::encode(nonce),
            issued_at: unix_now(),
            wants: own_wants.iter().map(|(_, want)| want.clone()).collect(),
            padding: String::new(),
            signature: String::new(),
        };
        request.padding = wants_padding(&request);
        let request = self.sign(request).await;
        let reply = transport
            .post(
                peer,
                PeerRequest {
                    path: WANTS_PATH,
                    content_type: "application/json",
                    body: json_body(&request)?,
                    max_response_bytes: MAX_WANTS_BYTES,
                    timeout: WANTS_TIMEOUT,
                },
            )
            .await?;
        let reply: AttachmentWantsResponse = match reply {
            PeerResponse { status: 200, body } => {
                serde_json::from_slice(&body).map_err(|e| format!("malformed wants response: {e}"))?
            }
            PeerResponse { status: 404, .. } => return Err(SessionError::Unsupported),
            PeerResponse { status, .. } => return Err(SessionError::Refused(status)),
        };
        reply.verify(&key).map_err(str::to_string)?;
        if reply.circle_id != circle_id
            || reply.responder_peer_id != peer.peer_id
            || reply.nonce != request.nonce
        {
            return Err(SessionError::Failed("wants response answers another request".into()));
        }
        if reply.wants.len() > MAX_WANTS {
            return Err(SessionError::Failed("too many wants in the response".into()));
        }

        let mut pulls = Vec::new();
        for (att, want) in own_wants {
            let status = reply.status.iter().find(|s| s.manifest_envelope_id == want.manifest_envelope_id);
            let Some(status) = status.filter(|s| s.status == WantStatus::Ready) else {
                continue;
            };
            let chunk_count = att.manifest.chunk_count;
            let missing = decode_bitmap(&want.missing, chunk_count).unwrap_or_default();
            let mut held = decode_bitmap(&status.held, chunk_count)
                .ok_or_else(|| "invalid chunk bitmap in wants response".to_string())?;
            held.retain(|index| missing.binary_search(index).is_ok());
            if held == missing {
                self.note_source(att.local_id, &peer.peer_id);
            }
            if !held.is_empty() {
                pulls.push((att, held));
            }
        }
        let mut pushes = Vec::new();
        for want in &reply.wants {
            let considered = self.consider_want(circle_id, &peer.peer_id, want).await?;
            if let (Some(att), false) = (considered.att, considered.held.is_empty()) {
                pushes.push((att, considered.held));
            }
        }
        if pulls.is_empty() && pushes.is_empty() {
            return Ok(0);
        }

        // Held only while chunks move, so an idle or slow-to-answer peer never blocks a transfer
        let _permit = self.0.transfers.acquire().await.map_err(|e| e.to_string())?;
        let mut moved = 0;
        let mut budget = self.0.config.chunks_per_exchange;
        for (att, held) in pulls {
            moved += self.pull_file(transport, peer, &own_peer_id, &att, held, &mut budget).await?;
        }
        let mut budget = self.0.config.chunks_per_exchange;
        for (att, held) in pushes {
            moved += self.push_file(transport, peer, &own_peer_id, &att, held, &mut budget).await?;
        }
        Ok(moved)
    }

    async fn pull_file(
        &self,
        transport: &dyn PeerTransport,
        peer: &PeerAddr,
        own_peer_id: &str,
        att: &StoredAttachment,
        mut held: Vec<u32>,
        budget: &mut usize,
    ) -> Result<usize, SessionError> {
        if !self.has_room(att).await? {
            return Ok(0);
        }
        rotate_randomly(&mut held);
        let mut moved = 0;
        for index in held {
            // Checked before every chunk, so that pausing or deleting takes effect at once
            if *budget == 0
                || self.is_distrusted(att.local_id, &peer.peer_id)
                || !attachments::is_wanted_from(self.pool(), att.local_id, &peer.peer_id).await?
            {
                break;
            }
            let Some(_claim) = self.claim_chunk(att.local_id, index) else {
                continue;
            };
            if attachments::has_chunk(self.pool(), att.local_id, index).await? {
                continue;
            }
            *budget -= 1;
            let request = self
                .sign(AttachmentPullRequest {
                    circle_id: att.circle_id.clone(),
                    sender_peer_id: own_peer_id.to_string(),
                    recipient_peer_id: peer.peer_id.clone(),
                    manifest_envelope_id: att.manifest_envelope_id.clone(),
                    chunk_index: index,
                    issued_at: unix_now(),
                    signature: String::new(),
                })
                .await;
            let reply = transport
                .post(
                    peer,
                    PeerRequest {
                        path: PULL_PATH,
                        content_type: "application/json",
                        body: json_body(&request)?,
                        max_response_bytes: MAX_FRAME_BYTES,
                        timeout: CHUNK_TIMEOUT,
                    },
                )
                .await?;
            if reply.status != 200 {
                break;
            }
            let (reply, chunk) = decode_frame::<PullReply>(&reply.body).map_err(str::to_string)?;
            if reply.status != WantStatus::Ready {
                // It was deleted there since the wants exchange
                self.live().sources.remove(&att.local_id);
                break;
            }
            if att.manifest.verify_chunk(index, chunk).is_err() {
                self.note_bad_chunk(att.local_id, &peer.peer_id);
                continue;
            }
            if self.live().sources.get(&att.local_id).is_some_and(|(id, _)| *id == peer.peer_id) {
                self.note_source(att.local_id, &peer.peer_id);
            }
            self.store_chunk(att, index, chunk).await?;
            moved += 1;
        }
        Ok(moved)
    }

    async fn push_file(
        &self,
        transport: &dyn PeerTransport,
        peer: &PeerAddr,
        own_peer_id: &str,
        att: &StoredAttachment,
        mut held: Vec<u32>,
        budget: &mut usize,
    ) -> Result<usize, SessionError> {
        rotate_randomly(&mut held);
        let (mut moved, mut duplicates) = (0, 0);
        for index in held {
            if *budget == 0 {
                break;
            }
            let chunk = attachments::read_chunk(self.pool(), self.vault(), att, index).await?;
            // Deleted here since the wants exchange
            let Some(chunk) = chunk else { break };
            *budget -= 1;
            let header = self
                .sign(AttachmentPushHeader {
                    circle_id: att.circle_id.clone(),
                    sender_peer_id: own_peer_id.to_string(),
                    recipient_peer_id: peer.peer_id.clone(),
                    manifest_envelope_id: att.manifest_envelope_id.clone(),
                    chunk_index: index,
                    chunk_hash: hex::encode(blake3::hash(&chunk).as_bytes()),
                    issued_at: unix_now(),
                    signature: String::new(),
                })
                .await;
            let reply = transport
                .post(
                    peer,
                    PeerRequest {
                        path: PUSH_PATH,
                        content_type: "application/octet-stream",
                        body: encode_frame(&header, &chunk)?,
                        max_response_bytes: MAX_PUSH_REPLY_BYTES,
                        timeout: CHUNK_TIMEOUT,
                    },
                )
                .await?;
            // Refused: no longer wanted, or no room
            if reply.status != 200 {
                break;
            }
            let reply: PushReply =
                serde_json::from_slice(&reply.body).map_err(|e| format!("malformed push reply: {e}"))?;
            match reply.status {
                PushStatus::Stored => moved += 1,
                // Someone else is delivering this file too
                PushStatus::Duplicate if duplicates < 2 => duplicates += 1,
                PushStatus::Duplicate => break,
            }
        }
        Ok(moved)
    }
}

#[cfg(test)]
mod tests;
