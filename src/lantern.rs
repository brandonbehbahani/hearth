use std::collections::HashSet;

use base64::prelude::*;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, SqlitePool};

use crate::circles::{compute_envelope_id, CircleEnvelopeWire};
use crate::{decode_hex_32, is_valid_onion_address};

pub const DEFAULT_LANTERN_TTL_SECS: i64 = 14 * 86_400; // 14 days
pub const MAX_ENVELOPES_PER_TAG: i64 = 200;
pub const MAX_BYTES_PER_TAG: i64 = 16 * 1024 * 1024; // 16 MiB
const TOKEN_HASH_DOMAIN: &[u8] = b"hearth-lantern-token-hash-v1\0";

fn hash_auth_token(token_hex: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TOKEN_HASH_DOMAIN);
    hasher.update(token_hex.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Initialize the zero-knowledge Lantern relay tables (`lantern_mailboxes` and `lantern_store`).
/// A Lantern NEVER joins any MLS group and stores only blinded tags and opaque padded ciphertexts.
pub async fn init_lantern_relay_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS lantern_mailboxes (
            circle_tag TEXT PRIMARY KEY,
            auth_token_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS lantern_store (
            envelope_id TEXT PRIMARY KEY,
            circle_tag TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            envelope_json TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            FOREIGN KEY(circle_tag) REFERENCES lantern_mailboxes(circle_tag) ON DELETE CASCADE
        );
        "#,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Attached Lantern metadata stored on a regular Circle member node.
#[derive(FromRow, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CircleLanternRecord {
    pub lantern_id: String,
    pub circle_id: String,
    pub onion_address: String,
    pub auth_credential: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LanternPushRequest {
    pub circle_tag: String,
    pub auth_token: String,
    pub envelopes: Vec<CircleEnvelopeWire>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LanternPushResponse {
    pub stored: usize,
    pub rejected: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LanternPullRequest {
    pub circle_tag: String,
    pub auth_token: String,
    pub known_envelope_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LanternPullResponse {
    pub circle_tag: String,
    pub envelopes: Vec<CircleEnvelopeWire>,
}

/// Check if Hearth was started in zero-knowledge Lantern relay mode (`--mode lantern` or `HEARTH_MODE=lantern`).
pub fn is_lantern_mode() -> bool {
    let args: Vec<String> = std::env::args().collect();
    for pair in args.windows(2) {
        if pair[0] == "--mode" && pair[1].eq_ignore_ascii_case("lantern") {
            return true;
        }
    }
    if args.iter().any(|a| a.eq_ignore_ascii_case("--mode=lantern")) {
        return true;
    }
    std::env::var("HEARTH_MODE")
        .map(|v| v.trim().eq_ignore_ascii_case("lantern"))
        .unwrap_or(false)
}

pub async fn prune_expired(pool: &SqlitePool, now_unix: i64) -> Result<u64, String> {
    let res = sqlx::query("DELETE FROM lantern_store WHERE expires_at <= ?")
        .bind(now_unix)
        .execute(pool)
        .await
        .map_err(|e| format!("lantern prune failed: {e}"))?;
    Ok(res.rows_affected())
}

/// Zero-knowledge push handler: verifies the rotating epoch `auth_token` against the blinded
/// `circle_tag`, checks per-mailbox quota, verifies each envelope's BLAKE3 `envelope_id`,
/// and stores opaque padded envelopes with a TTL.
pub async fn handle_lantern_push(
    pool: &SqlitePool,
    req: &LanternPushRequest,
    now_unix: i64,
) -> Result<LanternPushResponse, String> {
    if decode_hex_32(&req.circle_tag).is_none() {
        return Err("invalid blinded circle_tag (expected 32-byte hex)".into());
    }
    if decode_hex_32(&req.auth_token).is_none() {
        return Err("invalid lantern auth_token (expected 32-byte hex)".into());
    }

    let _ = prune_expired(pool, now_unix).await;
    let token_hash = hash_auth_token(&req.auth_token);

    let existing: Option<(String,)> =
        sqlx::query_as("SELECT auth_token_hash FROM lantern_mailboxes WHERE circle_tag = ?")
            .bind(&req.circle_tag)
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("db error: {e}"))?;

    match existing {
        Some((stored_hash,)) => {
            if stored_hash != token_hash {
                return Err("unauthorized lantern auth_token for circle_tag".into());
            }
        }
        None => {
            sqlx::query(
                "INSERT INTO lantern_mailboxes (circle_tag, auth_token_hash, created_at) VALUES (?, ?, ?)",
            )
            .bind(&req.circle_tag)
            .bind(&token_hash)
            .bind(now_unix)
            .execute(pool)
            .await
            .map_err(|e| format!("db insert mailbox failed: {e}"))?;
        }
    }

    let (mut current_count, mut current_bytes): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM lantern_store WHERE circle_tag = ?",
    )
    .bind(&req.circle_tag)
    .fetch_one(pool)
    .await
    .map_err(|e| format!("db quota check failed: {e}"))?;

    let mut stored = 0usize;
    let mut rejected = 0usize;
    let expires_at = now_unix + DEFAULT_LANTERN_TTL_SECS;

    for env in &req.envelopes {
        let Ok(raw_ct) = BASE64_STANDARD.decode(&env.mls_ciphertext_b64) else {
            rejected += 1;
            continue;
        };
        let expected_id = compute_envelope_id(
            &env.circle_id,
            env.epoch,
            &env.kind,
            &env.parents,
            &raw_ct,
        );
        if env.envelope_id != expected_id {
            rejected += 1;
            continue;
        }

        let Ok(json) = serde_json::to_string(env) else {
            rejected += 1;
            continue;
        };
        let size = json.len() as i64;
        if current_count >= MAX_ENVELOPES_PER_TAG || current_bytes + size > MAX_BYTES_PER_TAG {
            rejected += 1;
            continue;
        }

        let res = sqlx::query(
            "INSERT OR IGNORE INTO lantern_store (envelope_id, circle_tag, epoch, envelope_json, size_bytes, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&env.envelope_id)
        .bind(&req.circle_tag)
        .bind(env.epoch as i64)
        .bind(&json)
        .bind(size)
        .bind(expires_at)
        .execute(pool)
        .await;

        match res {
            Ok(r) => {
                if r.rows_affected() > 0 {
                    current_count += 1;
                    current_bytes += size;
                    stored += 1;
                }
            }
            Err(_) => rejected += 1,
        }
    }

    Ok(LanternPushResponse { stored, rejected })
}

/// Zero-knowledge pull handler: authenticates the epoch `auth_token` and returns
/// all non-expired envelopes for `circle_tag` not already known by the caller.
pub async fn handle_lantern_pull(
    pool: &SqlitePool,
    req: &LanternPullRequest,
    now_unix: i64,
) -> Result<LanternPullResponse, String> {
    if decode_hex_32(&req.circle_tag).is_none() || decode_hex_32(&req.auth_token).is_none() {
        return Err("invalid circle_tag or auth_token".into());
    }
    let _ = prune_expired(pool, now_unix).await;

    let token_hash = hash_auth_token(&req.auth_token);
    let existing: Option<(String,)> =
        sqlx::query_as("SELECT auth_token_hash FROM lantern_mailboxes WHERE circle_tag = ?")
            .bind(&req.circle_tag)
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("db error: {e}"))?;

    let Some((stored_hash,)) = existing else {
        return Ok(LanternPullResponse {
            circle_tag: req.circle_tag.clone(),
            envelopes: vec![],
        });
    };

    if stored_hash != token_hash {
        return Err("unauthorized lantern auth_token for circle_tag".into());
    }

    let known: HashSet<&str> = req.known_envelope_ids.iter().map(String::as_str).collect();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT envelope_id, envelope_json FROM lantern_store WHERE circle_tag = ? AND expires_at > ? ORDER BY rowid ASC",
    )
    .bind(&req.circle_tag)
    .bind(now_unix)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("db pull lantern envelopes failed: {e}"))?;

    let mut envelopes = Vec::new();
    for (id, json) in rows {
        if known.contains(id.as_str()) {
            continue;
        }
        if let Ok(env) = serde_json::from_str::<CircleEnvelopeWire>(&json) {
            envelopes.push(env);
        }
    }

    Ok(LanternPullResponse {
        circle_tag: req.circle_tag.clone(),
        envelopes,
    })
}

/// Attach a Lantern `.onion` relay to a Circle on the client node.
pub async fn attach_lantern_to_circle(
    pool: &SqlitePool,
    circle_id: &str,
    onion_address: &str,
    auth_credential: &str,
) -> Result<CircleLanternRecord, String> {
    let normalized = onion_address.trim().to_ascii_lowercase();
    if !is_valid_onion_address(&normalized) {
        return Err("invalid Lantern Tor v3 .onion address".into());
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hearth-lantern-id-v1\0");
    hasher.update(circle_id.as_bytes());
    hasher.update(normalized.as_bytes());
    let lantern_id = hex::encode(hasher.finalize().as_bytes());

    sqlx::query(
        "INSERT OR REPLACE INTO lanterns (lantern_id, circle_id, onion_address, auth_credential) VALUES (?, ?, ?, ?)",
    )
    .bind(&lantern_id)
    .bind(circle_id)
    .bind(&normalized)
    .bind(auth_credential.trim())
    .execute(pool)
    .await
    .map_err(|e| format!("db attach lantern failed: {e}"))?;

    Ok(CircleLanternRecord {
        lantern_id,
        circle_id: circle_id.to_string(),
        onion_address: normalized,
        auth_credential: auth_credential.trim().to_string(),
    })
}

pub async fn list_circle_lanterns(
    pool: &SqlitePool,
    circle_id: &str,
) -> Result<Vec<CircleLanternRecord>, String> {
    sqlx::query_as(
        "SELECT lantern_id, circle_id, onion_address, auth_credential FROM lanterns WHERE circle_id = ? ORDER BY created_at ASC",
    )
    .bind(circle_id)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("db list lanterns failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circles::{init_circle_tables, CircleEngine, ProcessedEnvelopeOutcome};
    use ed25519_dalek::SigningKey;
    use sqlx::sqlite::SqlitePoolOptions;

    const ALICE_ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion";
    const BOB_ONION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbd.onion";

    async fn mem_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        init_circle_tables(&pool).await.unwrap();
        init_lantern_relay_tables(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn zero_knowledge_lantern_relays_offline_pq_messages_and_blocks_unauthorized_tokens() {
        let alice_db = mem_pool().await;
        let bob_db = mem_pool().await;
        let lantern_db = mem_pool().await;

        let mut alice = CircleEngine::new(ALICE_ONION.into(), SigningKey::from_bytes(&[1; 32]), None, None).unwrap();
        let mut bob = CircleEngine::new(BOB_ONION.into(), SigningKey::from_bytes(&[2; 32]), None, None).unwrap();

        let circle = alice.create_circle(&alice_db, "LanternTest", "Alice").await.unwrap();
        let (inv, _) = alice.create_invite(&alice_db, &circle.circle_id, 3600, None).await.unwrap();
        let req = bob.build_join_request(&inv, "Bob").unwrap();
        let resp = alice.accept_join_request(&alice_db, &req).await.unwrap();
        bob.complete_join(&bob_db, &inv, &resp).await.unwrap();

        // Both Alice and Bob derive the EXACT same blinded Lantern credentials from MLS export_secret
        let (alice_tag, alice_token) = alice.export_lantern_credentials(&circle.circle_id).unwrap();
        let (bob_tag, bob_token) = bob.export_lantern_credentials(&circle.circle_id).unwrap();
        assert_eq!(alice_tag, bob_tag);
        assert_eq!(alice_token, bob_token);
        assert_ne!(alice_tag, circle.circle_id); // Blinded — Lantern never learns real circle_id!

        // Alice sends a message while Bob is offline and pushes it to the Lantern
        let (env, _) = alice
            .send_message(&alice_db, &circle.circle_id, "Alice", "Async message via Lantern!", false)
            .await
            .unwrap();

        let now = 1_700_000_000i64;
        let push_res = handle_lantern_push(
            &lantern_db,
            &LanternPushRequest {
                circle_tag: alice_tag.clone(),
                auth_token: alice_token.clone(),
                envelopes: vec![env.clone()],
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(push_res, LanternPushResponse { stored: 1, rejected: 0 });

        // Attacker with wrong auth_token cannot push or pull from that mailbox
        let wrong_token = hex::encode([0xEEu8; 32]);
        assert!(handle_lantern_pull(
            &lantern_db,
            &LanternPullRequest {
                circle_tag: alice_tag.clone(),
                auth_token: wrong_token,
                known_envelope_ids: vec![],
            },
            now,
        )
        .await
        .is_err());

        // Bob wakes up, pulls from Lantern using MLS-derived blinded tag + auth token, and decrypts
        let pulled = handle_lantern_pull(
            &lantern_db,
            &LanternPullRequest {
                circle_tag: bob_tag.clone(),
                auth_token: bob_token.clone(),
                known_envelope_ids: vec![],
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(pulled.envelopes.len(), 1);
        match bob.process_envelope(&bob_db, &pulled.envelopes[0]).await.unwrap() {
            ProcessedEnvelopeOutcome::MessageStored(rec) => {
                assert_eq!(rec.content, "Async message via Lantern!");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        // TTL pruning expires old envelopes cleanly
        let pruned = prune_expired(&lantern_db, now + DEFAULT_LANTERN_TTL_SECS + 1)
            .await
            .unwrap();
        assert_eq!(pruned, 1);
    }
}
