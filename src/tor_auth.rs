use std::str::FromStr;

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, CfgPath, TorClientConfig};
use arti_client::TorClient;
use rand::RngCore;
use sqlx::SqlitePool;
use tor_config::Reconfigure;
use tor_hscrypto::pk::{HsClientDescEncKey, HsClientDescEncSecretKey, HsId};
use tor_hsservice::config::restricted_discovery::HsClientNickname;
use tor_hsservice::config::{OnionServiceConfig, OnionServiceConfigBuilder};
use tor_hsservice::RunningOnionService;
use tor_keymgr::KeystoreSelector;
use tor_llcrypto::pk::curve25519;
use tor_rtcompat::PreferredRuntime;

use crate::decode_hex_32;

/// Initialize the SQLite table storing authorized Tor v3 Client Discovery public keys
/// (`descriptor:x25519:<base32>`) for Hearth's restricted-discovery onion service.
pub async fn init_tor_auth_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS tor_authorized_clients (
            client_slug TEXT PRIMARY KEY,
            peer_id TEXT NOT NULL DEFAULT '',
            circle_id TEXT NOT NULL DEFAULT '',
            auth_pubkey TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        "#,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Whether Tor v3 Restricted Discovery (dark onion service mode) is enabled.
/// Controlled via `HEARTH_RESTRICTED_DISCOVERY` (defaults to `true` unless set to `0` or `false`).
pub fn restricted_discovery_enabled() -> bool {
    match std::env::var("HEARTH_RESTRICTED_DISCOVERY") {
        Ok(val) => !matches!(val.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off"),
        Err(_) => true,
    }
}

/// Generate a fresh X25519 Tor v3 Client Discovery keypair.
/// Returns `(secret_key_hex, public_key_descriptor_x25519)`.
pub fn generate_client_auth_keypair() -> (String, String) {
    let mut secret_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let static_secret = curve25519::StaticSecret::from(secret_bytes);
    let sk: HsClientDescEncSecretKey = static_secret.into();
    let pk: HsClientDescEncKey = (&sk).into();
    (hex::encode(secret_bytes), pk.to_string())
}

/// Ensure at least one bootstrap key exists so Arti's `restricted_discovery.enabled = true`
/// validation succeeds even before the first invite is created.
pub async fn ensure_bootstrap_auth_key(pool: &SqlitePool) -> Result<(), String> {
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM tor_authorized_clients")
        .fetch_one(pool)
        .await
        .map_err(|e| format!("db count tor_authorized_clients failed: {e}"))?;

    if count.0 == 0 {
        let (_sk_hex, pk_str) = generate_client_auth_keypair();
        sqlx::query(
            "INSERT OR IGNORE INTO tor_authorized_clients (client_slug, peer_id, circle_id, auth_pubkey) VALUES ('hearth-self', 'self', '', ?)",
        )
        .bind(&pk_str)
        .execute(pool)
        .await
        .map_err(|e| format!("db insert bootstrap tor auth failed: {e}"))?;
    }
    Ok(())
}

/// Persist an authorized Tor client discovery public key (`descriptor:x25519:...`) for an invite or peer.
pub async fn authorize_client(
    pool: &SqlitePool,
    client_slug: &str,
    peer_id: &str,
    circle_id: &str,
    auth_pubkey: &str,
) -> Result<(), String> {
    // Validate slug & key format before persisting
    HsClientNickname::from_str(client_slug).map_err(|e| format!("invalid Tor client slug: {e}"))?;
    HsClientDescEncKey::from_str(auth_pubkey)
        .map_err(|e| format!("invalid Tor client auth public key: {e}"))?;

    sqlx::query(
        "INSERT OR REPLACE INTO tor_authorized_clients (client_slug, peer_id, circle_id, auth_pubkey) VALUES (?, ?, ?, ?)",
    )
    .bind(client_slug)
    .bind(peer_id)
    .bind(circle_id)
    .bind(auth_pubkey)
    .execute(pool)
    .await
    .map_err(|e| format!("db authorize_client failed: {e}"))?;
    Ok(())
}

/// Associate an invite's Tor client auth key with the redeemed peer's `peer_id`
/// so future eviction can revoke their Tor discovery key as well.
pub async fn bind_client_peer(
    pool: &SqlitePool,
    client_slug: &str,
    peer_id: &str,
) -> Result<(), String> {
    sqlx::query("UPDATE tor_authorized_clients SET peer_id = ? WHERE client_slug = ?")
        .bind(peer_id)
        .bind(client_slug)
        .execute(pool)
        .await
        .map_err(|e| format!("db bind_client_peer failed: {e}"))?;
    Ok(())
}

/// Remove a peer's Tor client discovery keys (called on Circle eviction).
pub async fn revoke_peer_clients(pool: &SqlitePool, peer_id: &str) -> Result<(), String> {
    sqlx::query("DELETE FROM tor_authorized_clients WHERE peer_id = ?")
        .bind(peer_id)
        .execute(pool)
        .await
        .map_err(|e| format!("db revoke_peer_clients failed: {e}"))?;
    ensure_bootstrap_auth_key(pool).await?;
    Ok(())
}

pub async fn list_authorized_clients(pool: &SqlitePool) -> Result<Vec<(String, String)>, String> {
    sqlx::query_as("SELECT client_slug, auth_pubkey FROM tor_authorized_clients ORDER BY client_slug ASC")
        .fetch_all(pool)
        .await
        .map_err(|e| format!("db list_authorized_clients failed: {e}"))
}

/// Build an Arti `OnionServiceConfig` with Tor v3 Restricted Discovery configured
/// from the authorized client key list.
pub fn build_onion_service_config(
    restricted: bool,
    authorized: &[(String, String)],
) -> Result<OnionServiceConfig, String> {
    let mut builder = OnionServiceConfigBuilder::default();
    builder.nickname("hearth".parse().map_err(|e| format!("bad hs nickname: {e}"))?);

    if restricted {
        let rd = builder.restricted_discovery();
        rd.enabled(true);
        let static_keys = rd.static_keys();
        for (slug, pubkey) in authorized {
            let nick = HsClientNickname::from_str(slug)
                .map_err(|e| format!("invalid client slug '{slug}': {e}"))?;
            let key = HsClientDescEncKey::from_str(pubkey)
                .map_err(|e| format!("invalid client key for '{slug}': {e}"))?;
            static_keys.access().push((nick, key));
        }
    }

    builder
        .build()
        .map_err(|e| format!("failed to build OnionServiceConfig: {e}"))
}

/// Live-reconfigure the running Arti onion service to immediately republish its
/// encrypted descriptor with the latest authorized client keys.
pub async fn reload_onion_service_auth(
    pool: &SqlitePool,
    onion_service: &RunningOnionService,
    restricted: bool,
) -> Result<(), String> {
    if !restricted {
        return Ok(());
    }
    ensure_bootstrap_auth_key(pool).await?;
    let clients = list_authorized_clients(pool).await?;
    let cfg = build_onion_service_config(true, &clients)?;
    onion_service
        .reconfigure(cfg, Reconfigure::AllOrNothing)
        .map_err(|e| format!("failed to reconfigure onion service restricted discovery: {e}"))?;
    Ok(())
}

/// Client side: install a peer's Tor v3 Client Discovery secret key (from a `MemberVouch`
/// invite) into Arti's primary keystore so this client can discover and connect to the
/// peer's dark, restricted-discovery `.onion` service.
pub fn install_client_discovery_secret(
    tor_client: &TorClient<PreferredRuntime>,
    target_onion: &str,
    secret_hex: &str,
) -> Result<(), String> {
    let hsid = HsId::from_str(target_onion)
        .map_err(|e| format!("invalid target .onion HsId: {e}"))?;
    let sk_bytes = decode_hex_32(secret_hex)
        .ok_or("invalid Tor client auth secret key hex (expected 32 bytes)")?;
    let static_secret = curve25519::StaticSecret::from(sk_bytes);
    let sk: HsClientDescEncSecretKey = static_secret.into();

    // Remove any previous key for this HsId so re-inviting / rotating works cleanly
    let _ = tor_client.remove_service_discovery_key(KeystoreSelector::Primary, hsid);
    tor_client
        .insert_service_discovery_key(KeystoreSelector::Primary, hsid, sk)
        .map_err(|e| format!("failed to insert Tor service discovery key: {e}"))?;
    Ok(())
}

/// Build an Arti `TorClientConfig`, optionally enabling Tor bridges and pluggable
/// transports (`obfs4` / `snowflake`) from `HEARTH_TOR_BRIDGES`, `HEARTH_TOR_PT_OBFS4`,
/// and `HEARTH_TOR_PT_SNOWFLAKE` for censored networks.
pub fn build_tor_client_config_from_env() -> Result<(TorClientConfig, usize), String> {
    let raw_bridges = std::env::var("HEARTH_TOR_BRIDGES").unwrap_or_default();
    let obfs4_path = std::env::var("HEARTH_TOR_PT_OBFS4")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let snowflake_path = std::env::var("HEARTH_TOR_PT_SNOWFLAKE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    build_tor_client_config(&raw_bridges, obfs4_path.as_deref(), snowflake_path.as_deref())
}

pub fn build_tor_client_config(
    raw_bridges: &str,
    obfs4_binary: Option<&str>,
    snowflake_binary: Option<&str>,
) -> Result<(TorClientConfig, usize), String> {
    let lines: Vec<&str> = raw_bridges
        .split(['\n', ';'])
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    if lines.is_empty() {
        return Ok((TorClientConfig::default(), 0));
    }

    let mut builder = TorClientConfig::builder();
    for line in &lines {
        let parsed: BridgeConfigBuilder = line
            .parse()
            .map_err(|e| format!("invalid Tor bridge line '{line}': {e}"))?;
        builder.bridges().bridges().push(parsed);
    }

    if let Some(path) = obfs4_binary {
        let mut transport = TransportConfigBuilder::default();
        transport
            .protocols(vec!["obfs4".parse().map_err(|e| format!("bad pt proto: {e}"))?])
            .path(CfgPath::new(path.to_string()))
            .run_on_startup(true);
        builder.bridges().transports().push(transport);
    }

    if let Some(path) = snowflake_binary {
        let mut transport = TransportConfigBuilder::default();
        transport
            .protocols(vec!["snowflake".parse().map_err(|e| format!("bad pt proto: {e}"))?])
            .path(CfgPath::new(path.to_string()))
            .run_on_startup(true);
        builder.bridges().transports().push(transport);
    }

    let config = builder
        .build()
        .map_err(|e| format!("failed to build TorClientConfig with bridges: {e}"))?;
    Ok((config, lines.len()))
}

/// Build a valid `HsClientNickname` slug for an invite ID prefix.
pub fn invite_auth_slug(invite_id_hex: &str) -> String {
    let prefix = &invite_id_hex[..invite_id_hex.len().min(16)];
    format!("inv-{prefix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    #[test]
    fn generates_valid_descriptor_x25519_and_builds_restricted_config() {
        let (sk_hex, pk_str) = generate_client_auth_keypair();
        assert_eq!(sk_hex.len(), 64);
        assert!(pk_str.starts_with("descriptor:x25519:"));
        assert!(HsClientDescEncKey::from_str(&pk_str).is_ok());

        let cfg = build_onion_service_config(true, &[("inv-0123456789abcdef".into(), pk_str)])
            .expect("restricted discovery config should build");
        assert_eq!(cfg.nickname().to_string(), "hearth");
    }

    #[tokio::test]
    async fn authorize_bind_and_revoke_persists_in_sqlite() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        init_tor_auth_table(&pool).await.unwrap();

        let (_, pk) = generate_client_auth_keypair();
        let slug = invite_auth_slug("abcdef0123456789fedcba");
        authorize_client(&pool, &slug, "", "circle1", &pk)
            .await
            .unwrap();
        bind_client_peer(&pool, &slug, "peer-bob").await.unwrap();

        let list = list_authorized_clients(&pool).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, slug);

        revoke_peer_clients(&pool, "peer-bob").await.unwrap();
        let after = list_authorized_clients(&pool).await.unwrap();
        // Bob's key is removed; bootstrap self-key ensures restricted discovery stays valid
        assert!(after.iter().all(|(s, _)| s != &slug));
        assert!(after.iter().any(|(s, _)| s == "hearth-self"));
    }

    #[test]
    fn tor_client_config_parses_obfs4_bridge_lines() {
        let (default_cfg, count0) = build_tor_client_config("", None, None).unwrap();
        assert_eq!(count0, 0);
        let _ = default_cfg;

        let sample_bridge = "Bridge obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
        let (_bridge_cfg, count1) =
            build_tor_client_config(sample_bridge, Some("/usr/bin/obfs4proxy"), None).unwrap();
        assert_eq!(count1, 1);

        assert!(build_tor_client_config("not a valid bridge", None, None).is_err());
    }
}
