use base64::prelude::*;
use ed25519_dalek::{Signature, Signer as _, SigningKey};
use serde::{Deserialize, Serialize};

use crate::circles::derive_peer_id;
use crate::{decode_hex_32, decode_hex_64, is_valid_onion_address, parse_verifying_key, push_len_prefixed};

pub const BRIDGE_INTRO_URI_PREFIX: &str = "hearth://bridge-intro/v1/";
const BRIDGE_INTRO_DOMAIN: &[u8] = b"hearth-bridge-intro-v1\0";
const BRIDGE_SHARE_DOMAIN: &[u8] = b"hearth-bridge-share-v1\0";

/// Cross-Circle **Vouched Introduction** (`hearth://bridge-intro/v1/...`).
///
/// Lets a member of Circle A cryptographically vouch for a trusted friend from
/// Circle B without exposing Circle B's membership list or private messages.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VouchedIntroduction {
    pub introduced_peer_id: String,
    pub introduced_onion: String,
    pub introduced_signing_pk: String,
    pub introduced_display_name: String,
    pub source_circle_label: String,
    pub note: String,
    pub vouched_by_peer_id: String,
    pub vouched_by_signing_pk: String,
    pub expires_at: i64,
    pub signature: String,
}

impl VouchedIntroduction {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(BRIDGE_INTRO_DOMAIN);
        push_len_prefixed(&mut buf, self.introduced_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.introduced_onion.as_bytes());
        push_len_prefixed(&mut buf, self.introduced_signing_pk.as_bytes());
        push_len_prefixed(&mut buf, self.introduced_display_name.as_bytes());
        push_len_prefixed(&mut buf, self.source_circle_label.as_bytes());
        push_len_prefixed(&mut buf, self.note.as_bytes());
        push_len_prefixed(&mut buf, self.vouched_by_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.vouched_by_signing_pk.as_bytes());
        buf.extend_from_slice(&self.expires_at.to_be_bytes());
        buf
    }

    pub fn sign(mut self, voucher_signing_key: &SigningKey) -> Self {
        let sig = voucher_signing_key.sign(&self.canonical_bytes()).to_bytes();
        self.signature = hex::encode(sig);
        self
    }

    pub fn verify(&self, now_unix: i64) -> Result<(), String> {
        if now_unix > self.expires_at {
            return Err("vouched introduction has expired".into());
        }
        if !is_valid_onion_address(&self.introduced_onion)
            || self.introduced_onion != self.introduced_onion.to_ascii_lowercase()
        {
            return Err("invalid introduced onion address".into());
        }
        let intro_pk =
            decode_hex_32(&self.introduced_signing_pk).ok_or("invalid introduced signing pk")?;
        if self.introduced_peer_id != derive_peer_id(&intro_pk) {
            return Err("introduced_peer_id does not match introduced_signing_pk".into());
        }
        let voucher_pk =
            decode_hex_32(&self.vouched_by_signing_pk).ok_or("invalid voucher signing pk")?;
        if self.vouched_by_peer_id != derive_peer_id(&voucher_pk) {
            return Err("vouched_by_peer_id does not match vouched_by_signing_pk".into());
        }

        let vk = parse_verifying_key(&self.vouched_by_signing_pk).map_err(|e| e.to_string())?;
        let sig_bytes = decode_hex_64(&self.signature).ok_or("invalid introduction signature")?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&self.canonical_bytes(), &sig)
            .map_err(|_| "vouched introduction signature verification failed".to_string())
    }

    pub fn encode_uri(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!(
            "{}{}",
            BRIDGE_INTRO_URI_PREFIX,
            BASE64_URL_SAFE_NO_PAD.encode(json)
        ))
    }

    pub fn decode_uri(uri: &str) -> Result<Self, String> {
        let encoded = uri
            .trim()
            .strip_prefix(BRIDGE_INTRO_URI_PREFIX)
            .ok_or("introduction URI must start with hearth://bridge-intro/v1/")?;
        let bytes = BASE64_URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "invalid base64url in introduction URI")?;
        serde_json::from_slice(&bytes).map_err(|_| "invalid introduction JSON".into())
    }
}

/// Consent-gated cross-Circle post attestation (`BridgeShare`).
/// Only permitted when the original author marked their message `shareable = true`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BridgeShareAttestation {
    pub source_circle_label: String,
    pub source_envelope_id: String,
    pub original_author_name: Option<String>,
    pub original_author_peer_id: Option<String>,
    pub bridged_by_peer_id: String,
    pub bridged_by_name: String,
    pub content: String,
    pub bridged_at: String,
    pub signature: String,
}

impl BridgeShareAttestation {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(BRIDGE_SHARE_DOMAIN);
        push_len_prefixed(&mut buf, self.source_circle_label.as_bytes());
        push_len_prefixed(&mut buf, self.source_envelope_id.as_bytes());
        match self.original_author_name.as_deref() {
            Some(n) => {
                buf.push(1);
                push_len_prefixed(&mut buf, n.as_bytes());
            }
            None => buf.push(0),
        }
        match self.original_author_peer_id.as_deref() {
            Some(p) => {
                buf.push(1);
                push_len_prefixed(&mut buf, p.as_bytes());
            }
            None => buf.push(0),
        }
        push_len_prefixed(&mut buf, self.bridged_by_peer_id.as_bytes());
        push_len_prefixed(&mut buf, self.bridged_by_name.as_bytes());
        push_len_prefixed(&mut buf, self.content.as_bytes());
        push_len_prefixed(&mut buf, self.bridged_at.as_bytes());
        buf
    }

    pub fn sign(mut self, bridger_signing_key: &SigningKey) -> Self {
        let sig = bridger_signing_key.sign(&self.canonical_bytes()).to_bytes();
        self.signature = hex::encode(sig);
        self
    }

    pub fn verify(&self, bridger_signing_pk_hex: &str) -> Result<(), String> {
        let vk = parse_verifying_key(bridger_signing_pk_hex).map_err(|e| e.to_string())?;
        let sig_bytes = decode_hex_64(&self.signature).ok_or("invalid bridge share signature")?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&self.canonical_bytes(), &sig)
            .map_err(|_| "bridge share signature verification failed".to_string())
    }

    pub fn format_display(&self) -> String {
        let attribution = match &self.original_author_name {
            Some(author) => format!("by {author}, bridged via {}", self.bridged_by_name),
            None => format!("bridged anonymously via {}", self.bridged_by_name),
        };
        format!(
            "[BRIDGE · {} · {}]\n{}",
            self.source_circle_label, attribution, self.content
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circles::{init_circle_tables, CircleEngine, ProcessedEnvelopeOutcome};
    use sqlx::sqlite::SqlitePoolOptions;
    use sqlx::SqlitePool;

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

    #[test]
    fn vouched_introduction_uri_roundtrip_and_tamper_detection() {
        let alice_sk = SigningKey::from_bytes(&[1; 32]);
        let carol_sk = SigningKey::from_bytes(&[3; 32]);
        let now = 1_700_000_000i64;

        let intro = VouchedIntroduction {
            introduced_peer_id: derive_peer_id(&carol_sk.verifying_key().to_bytes()),
            introduced_onion: CAROL_ONION.into(),
            introduced_signing_pk: hex::encode(carol_sk.verifying_key().to_bytes()),
            introduced_display_name: "Carol".into(),
            source_circle_label: "Maker Space".into(),
            note: "Worked together on solar mesh nodes".into(),
            vouched_by_peer_id: derive_peer_id(&alice_sk.verifying_key().to_bytes()),
            vouched_by_signing_pk: hex::encode(alice_sk.verifying_key().to_bytes()),
            expires_at: now + 3600,
            signature: String::new(),
        }
        .sign(&alice_sk);

        let uri = intro.encode_uri().unwrap();
        assert!(uri.starts_with(BRIDGE_INTRO_URI_PREFIX));
        let decoded = VouchedIntroduction::decode_uri(&uri).unwrap();
        assert!(decoded.verify(now).is_ok());

        // Expired or tampered introductions fail verification
        assert!(decoded.verify(now + 4000).is_err());
        let mut tampered = decoded.clone();
        tampered.note = "Fake vouch".into();
        assert!(tampered.verify(now).is_err());
    }

    #[tokio::test]
    async fn bridge_share_enforces_author_shareable_consent() {
        let alice_db = mem_pool().await;
        let bob_db = mem_pool().await;

        let mut alice = CircleEngine::new(ALICE_ONION.into(), SigningKey::from_bytes(&[1; 32]), None, None).unwrap();
        let mut bob = CircleEngine::new(BOB_ONION.into(), SigningKey::from_bytes(&[2; 32]), None, None).unwrap();

        // Alice belongs to both Circle A (Maker Space) and Circle B (Neighborhood, with Bob)
        let circle_a = alice.create_circle(&alice_db, "Maker Space", "Alice").await.unwrap();
        let circle_b = alice.create_circle(&alice_db, "Neighborhood", "Alice").await.unwrap();

        let (inv_b, _) = alice.create_invite(&alice_db, &circle_b.circle_id, 3600, None).await.unwrap();
        let req_b = bob.build_join_request(&inv_b, "Bob").unwrap();
        let resp_b = alice.accept_join_request(&alice_db, &req_b).await.unwrap();
        bob.complete_join(&bob_db, &inv_b, &resp_b).await.unwrap();

        // 1. Private message (shareable = false) MUST be blocked from bridging
        let (_, private_msg) = alice
            .send_message(&alice_db, &circle_a.circle_id, "Alice", "Private Maker Space note", false)
            .await
            .unwrap();
        assert!(alice
            .bridge_share_message(
                &alice_db,
                &circle_a.circle_id,
                &private_msg.envelope_id,
                &circle_b.circle_id,
                "Alice",
                true,
            )
            .await
            .is_err());

        // 2. Consent-marked message (shareable = true) bridges cleanly into Circle B
        let (_, shareable_msg) = alice
            .send_message(&alice_db, &circle_a.circle_id, "Alice", "Community tool library open Saturday!", true)
            .await
            .unwrap();
        let (bridged_env, _record, attestation) = alice
            .bridge_share_message(
                &alice_db,
                &circle_a.circle_id,
                &shareable_msg.envelope_id,
                &circle_b.circle_id,
                "Alice",
                true,
            )
            .await
            .unwrap();

        assert!(attestation
            .verify(&hex::encode(SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()))
            .is_ok());

        // Bob in Circle B receives the bridged post without learning anything about Circle A's members
        match bob.process_envelope(&bob_db, &bridged_env).await.unwrap() {
            ProcessedEnvelopeOutcome::MessageStored(rec) => {
                assert!(rec.content.contains("[BRIDGE · Maker Space · by Alice"));
                assert!(rec.content.contains("Community tool library open Saturday!"));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}
