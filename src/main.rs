mod bridges;
mod circles;
mod lantern;
mod tor_auth;
mod vault;

use axum::{
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Form, Json, Router,
};
use askama::Template;
use serde::Deserialize;
use sqlx::{sqlite::SqlitePoolOptions, FromRow, SqlitePool};
use std::{net::SocketAddr, path::Path as FsPath, sync::Arc};
use tokio::net::TcpListener;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use arti_client::{TorClient, TorClientConfig};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use futures::StreamExt;
use tor_rtcompat::PreferredRuntime;
use tor_hsservice::RunningOnionService;
use tor_cell::relaycell::msg::Connected;
use tower_http::services::ServeDir;
use crypto_box::{SecretKey as EncSecretKey, PublicKey as EncPublicKey, ChaChaBox as EncBox};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaChaKey, Nonce as ChaChaNonce};
use chacha20poly1305::aead::{Aead, KeyInit};
use rand::RngCore;

const IDENTITY_CARD_DOMAIN: &[u8] = b"hearth-identity-card-v1\0";
const MESSAGE_SIG_DOMAIN: &[u8] = b"hearth-message-v1\0";
const SYNC_PAYLOAD_DOMAIN: &[u8] = b"hearth-sync-v1\0";
const MAX_SYNC_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

async fn init_db(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            content TEXT NOT NULL,
            signature TEXT,
            file_data BLOB,
            file_name TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            is_encrypted BOOLEAN DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS peers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nickname TEXT NOT NULL,
            onion_address TEXT NOT NULL UNIQUE,
            public_key TEXT NOT NULL DEFAULT '',
            signing_public_key TEXT NOT NULL DEFAULT '',
            identity_seq INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS peer_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            peer_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            signature TEXT UNIQUE NOT NULL,
            file_data BLOB,
            file_name TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            is_encrypted BOOLEAN DEFAULT 0,
            FOREIGN KEY(peer_id) REFERENCES peers(id)
        );
        "#,
    )
    .execute(pool)
    .await?;

    // --- Migrations for existing databases ---
    // SQLite doesn't support ADD COLUMN IF NOT EXISTS, so we try and ignore errors
    let _ = sqlx::query("ALTER TABLE messages ADD COLUMN is_encrypted BOOLEAN DEFAULT 0").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE peers ADD COLUMN public_key TEXT NOT NULL DEFAULT ''").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE peers ADD COLUMN signing_public_key TEXT NOT NULL DEFAULT ''").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE peers ADD COLUMN identity_seq INTEGER NOT NULL DEFAULT 0").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE peer_messages ADD COLUMN is_encrypted BOOLEAN DEFAULT 0").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE messages ADD COLUMN signature TEXT").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE messages ADD COLUMN file_data BLOB").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE messages ADD COLUMN file_name TEXT").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE peer_messages ADD COLUMN signature TEXT").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE peer_messages ADD COLUMN file_data BLOB").execute(pool).await;
    let _ = sqlx::query("ALTER TABLE peer_messages ADD COLUMN file_name TEXT").execute(pool).await;

    circles::init_circle_tables(pool).await?;
    tor_auth::init_tor_auth_table(pool).await?;
    lantern::init_lantern_relay_tables(pool).await?;

    Ok(())
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}


// --- Identity Key Management (Vault-Protected at Rest) ---
fn get_or_create_identity(vault: &vault::Vault) -> anyhow::Result<SigningKey> {
    let key_path = FsPath::new("identity.key");
    if key_path.exists() {
        println!("🔑 Loading identity key...");
        let bytes = vault
            .read_secret_file(key_path)
            .map_err(|e| anyhow::anyhow!("Failed to load identity.key: {e}"))?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid identity.key length"))?;
        Ok(SigningKey::from_bytes(&bytes))
    } else {
        println!("🔑 Generating new identity key...");
        let mut rng = OsRng;
        let key = SigningKey::generate(&mut rng);
        vault
            .write_secret_file(key_path, &key.to_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to save identity.key: {e}"))?;
        Ok(key)
    }
}

fn get_or_create_encryption_key(vault: &vault::Vault) -> anyhow::Result<EncSecretKey> {
    let key_path = FsPath::new("encryption.key");
    if key_path.exists() {
        println!("🔐 Loading encryption key...");
        let bytes = vault
            .read_secret_file(key_path)
            .map_err(|e| anyhow::anyhow!("Failed to load encryption.key: {e}"))?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid encryption.key length"))?;
        Ok(EncSecretKey::from(bytes))
    } else {
        println!("🔐 Generating new encryption key...");
        let mut rng = OsRng;
        let key = EncSecretKey::generate(&mut rng);
        vault
            .write_secret_file(key_path, &key.to_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to save encryption.key: {e}"))?;
        Ok(key)
    }
}


#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "hearth=debug".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    if lantern::is_lantern_mode() {
        return run_lantern_relay().await;
    }

    let database_url = "sqlite://chat.db?mode=rwc";
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect(database_url)
        .await?;

    init_db(&pool).await?;

    // --- Cleanup invalid peers from previous sessions ---
    let _ = sqlx::query("DELETE FROM peers WHERE onion_address = 'onion_address_123.onion'")
        .execute(&pool)
        .await;

    println!("---------------------------------------");
    println!("🔥 HEARTH: ZEN EDITION v0.1");
    println!("---------------------------------------");
    println!("✅ Database mounted: ./chat.db");

    let vault = Arc::new(vault::Vault::from_env().map_err(|e| anyhow::anyhow!(e))?);
    if vault.is_encrypted() {
        println!("🔒 Vault At-Rest Encryption: ACTIVE (Argon2id + ChaCha20-Poly1305 for keys + chat.db)");
    } else {
        println!("⚠️  Vault At-Rest Encryption: UNLOCKED (set HEARTH_PASSPHRASE to seal keys & chat.db on disk)");
    }

    let signing_key = get_or_create_identity(&vault)?;
    let encryption_key = get_or_create_encryption_key(&vault)?;

    // --- Tor Integration ---
    println!("🧅 Bootstrapping Tor (this may take a while)...");
    let config = TorClientConfig::default();
    let tor_client = TorClient::create_bootstrapped(config).await?;
    println!("✅ Tor bootstrapped successfully!");

    // --- Launch Onion Service (with Tor v3 Restricted Discovery / Client Auth) ---
    let restricted_discovery = tor_auth::restricted_discovery_enabled();
    if restricted_discovery {
        tor_auth::ensure_bootstrap_auth_key(&pool)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
    }
    let authorized_clients = tor_auth::list_authorized_clients(&pool)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    let onion_config = tor_auth::build_onion_service_config(restricted_discovery, &authorized_clients)
        .map_err(|e| anyhow::anyhow!(e))?;

    let (onion_service, mut rend_requests) = tor_client.launch_onion_service(onion_config)?;

    let onion_address = onion_service
        .onion_name()
        .map(|name| name.to_string().to_ascii_lowercase())
        .unwrap_or_else(|| "Generating...".to_string());

    println!("---------------------------------------");
    println!("🧅 Onion Service: {}", onion_address);
    println!(
        "🛡️  Tor v3 Restricted Discovery: {}",
        if restricted_discovery { "ENABLED (dark mode)" } else { "OPEN" }
    );
    println!("---------------------------------------");

    // Bind dedicated internal P2P listener so Tor ONLY reaches /api/*
    // and never exposes the local UI (/messages, /send, /connect, /circles).
    let p2p_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let p2p_addr = p2p_listener.local_addr()?;

    // Background task to handle incoming Tor connections
    tokio::spawn(async move {
        while let Some(rend_request) = rend_requests.next().await {
            let p2p_addr = p2p_addr;
            tokio::spawn(async move {
                if let Ok(mut stream_requests) = rend_request.accept().await {
                    while let Some(stream_request) = stream_requests.next().await {
                        let p2p_addr = p2p_addr;
                        tokio::spawn(async move {
                            if let Ok(mut tor_stream) = stream_request.accept(Connected::new_empty()).await {
                                if let Ok(mut local_stream) = tokio::net::TcpStream::connect(p2p_addr).await {
                                    let _ = tokio::io::copy_bidirectional(&mut tor_stream, &mut local_stream).await;
                                }
                            }
                        });
                    }
                }
            });
        }
    });

    // --- Build App with Onion Address in State ---
    let circle_engine = circles::CircleEngine::new(
        onion_address.clone(),
        signing_key.clone(),
        Some(circles::default_mls_store_path()),
        Some(vault.clone()),
    )
    .map_err(|e| anyhow::anyhow!("Failed to initialize Circle MLS engine: {e}"))?;

    println!("🛡️  MLS Ciphersuite: {:?}", circles::CIRCLE_CIPHERSUITE);
    println!("🆔 Peer ID: {}", circle_engine.peer_id());

    let app_state = Arc::new(AppState {
        pool,
        onion_address: onion_address.clone(),
        tor_client: tor_client.clone(),
        onion_service,
        restricted_discovery,
        vault_encrypted: vault.is_encrypted(),
        signing_key,
        encryption_key,
        circle_engine: Arc::new(tokio::sync::Mutex::new(circle_engine)),
    });

    // --- Batched Fixed-Interval Circle DAG Sync Worker (Anti-Timing Correlation) ---
    let circle_sync_state = app_state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            let all_circles = circles::CircleEngine::list_circles(&circle_sync_state.pool)
                .await
                .unwrap_or_default();

            for circle in all_circles {
                let members =
                    circles::CircleEngine::list_members(&circle_sync_state.pool, &circle.circle_id)
                        .await
                        .unwrap_or_default();
                let local_envelopes = circles::CircleEngine::list_envelopes(
                    &circle_sync_state.pool,
                    &circle.circle_id,
                )
                .await
                .unwrap_or_default();
                let known_ids: Vec<String> = local_envelopes
                    .iter()
                    .map(|e| e.envelope_id.clone())
                    .collect();

                let (sync_req, lantern_creds) = {
                    let engine = circle_sync_state.circle_engine.lock().await;
                    let req = engine.sign_batch_sync_request(
                        &circle.circle_id,
                        known_ids.clone(),
                        local_envelopes.clone(),
                    );
                    let creds = engine.export_lantern_credentials(&circle.circle_id).ok();
                    (req, creds)
                };

                // 1. Direct member-to-member batched Circle sync
                for member in members {
                    if member.status != "active"
                        || member.onion_address == circle_sync_state.onion_address
                    {
                        continue;
                    }
                    let state = circle_sync_state.clone();
                    let req = sync_req.clone();
                    let target_onion = member.onion_address;
                    tokio::spawn(async move {
                        if let Ok(resp) = tor_post_json::<_, circles::CircleBatchSyncResponse>(
                            &state.tor_client,
                            &target_onion,
                            "/api/v1/circle/sync",
                            &req,
                        )
                        .await
                        {
                            let mut engine = state.circle_engine.lock().await;
                            for env in &resp.envelopes {
                                let _ = engine.process_envelope(&state.pool, env).await;
                            }
                        }
                    });
                }

                // 2. Zero-Knowledge Lantern relay push + pull for offline delivery
                if let Some((circle_tag, auth_token)) = lantern_creds {
                    let attached_lanterns =
                        lantern::list_circle_lanterns(&circle_sync_state.pool, &circle.circle_id)
                            .await
                            .unwrap_or_default();
                    for l in attached_lanterns {
                        let state = circle_sync_state.clone();
                        let push_req = lantern::LanternPushRequest {
                            circle_tag: circle_tag.clone(),
                            auth_token: auth_token.clone(),
                            envelopes: local_envelopes.clone(),
                        };
                        let pull_req = lantern::LanternPullRequest {
                            circle_tag: circle_tag.clone(),
                            auth_token: auth_token.clone(),
                            known_envelope_ids: known_ids.clone(),
                        };
                        let target_onion = l.onion_address;
                        tokio::spawn(async move {
                            let _ = tor_post_json::<_, lantern::LanternPushResponse>(
                                &state.tor_client,
                                &target_onion,
                                "/api/v1/lantern/push",
                                &push_req,
                            )
                            .await;
                            if let Ok(pulled) = tor_post_json::<_, lantern::LanternPullResponse>(
                                &state.tor_client,
                                &target_onion,
                                "/api/v1/lantern/pull",
                                &pull_req,
                            )
                            .await
                            {
                                let mut engine = state.circle_engine.lock().await;
                                for env in &pulled.envelopes {
                                    let _ = engine.process_envelope(&state.pool, env).await;
                                }
                            }
                        });
                    }
                }
            }
        }
    });

    // --- Sync Worker ---
    let sync_state = app_state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            println!("🔄 ZEN SYNC: Starting sync cycle...");

            let peers = sqlx::query_as::<_, Peer>("SELECT * FROM peers")
                .fetch_all(&sync_state.pool)
                .await
                .unwrap_or_default();

            for peer in peers {
                let state = sync_state.clone();
                let peer_nick = peer.nickname.clone();
                let peer_onion = peer.onion_address.clone();

                tokio::spawn(async move {
                    println!("🔄 SYNC: Connecting to {} ({})...", peer_nick, peer_onion);

                    match state.tor_client.connect((peer_onion.clone(), 80)).await {
                        Ok(mut stream) => {
                            let sync_payload = build_sync_payload(
                                &state.pool,
                                &state.onion_address,
                                &state.signing_key,
                                &state.encryption_key,
                            )
                            .await;

                            let body = match serde_json::to_string(&sync_payload) {
                                Ok(b) => b,
                                Err(_) => return,
                            };
                            let content_length = body.len();

                            let request = format!(
                                "POST /api/sync HTTP/1.1\r\n\
                                Host: {peer_onion}\r\n\
                                Content-Type: application/json\r\n\
                                Content-Length: {content_length}\r\n\
                                Connection: close\r\n\
                                \r\n\
                                {body}"
                            );

                            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                            if let Err(e) = stream.write_all(request.as_bytes()).await {
                                println!("❌ SYNC: Failed to write to {}: {}", peer_nick, e);
                                return;
                            }

                            let mut response = String::new();
                            if let Err(e) = stream.read_to_string(&mut response).await {
                                println!("❌ SYNC: Failed to read from {}: {}", peer_nick, e);
                                return;
                            }

                            if !response.starts_with("HTTP/1.1 200") && !response.starts_with("HTTP/1.0 200") {
                                let status_line = response.lines().next().unwrap_or("empty response");
                                println!("⚠️ SYNC: {} rejected sync ({})", peer_nick, status_line);
                                return;
                            }

                            if let Some(json_start) = response.find("\r\n\r\n") {
                                let body = &response[json_start + 4..];
                                match serde_json::from_str::<SyncPayload>(body) {
                                    Ok(resp_payload) => {
                                        match process_incoming_sync(
                                            &state.pool,
                                            &state.onion_address,
                                            &resp_payload,
                                            Some(&peer_onion),
                                        )
                                        .await
                                        {
                                            Ok(stats) => {
                                                println!(
                                                    "✅ SYNC: Synced with {} (accepted: {}, rejected: {})",
                                                    peer_nick, stats.accepted, stats.rejected
                                                );
                                            }
                                            Err(err) => {
                                                println!("🚨 SECURITY: Rejected sync response from {}: {}", peer_nick, err);
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        println!("❌ SYNC: Invalid JSON response from {}: {}", peer_nick, e);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            println!("❌ SYNC: Could not reach {}: {}", peer_nick, e);
                        }
                    }
                });
            }
        }
    });

    let ui_app = Router::new()
        .route("/", get(index))
        .route("/messages", get(get_messages))
        .route("/send", post(send_message))
        .route("/connect", post(connect_peer))
        .route("/peer-list", get(get_peer_list))
        .route("/peer/:id", delete(delete_peer))
        .route("/circles", get(list_circles_handler).post(create_circle_handler))
        .route("/circles/join", post(join_circle_handler))
        .route("/circles/:id/invite", post(create_circle_invite_handler))
        .route(
            "/circles/:id/messages",
            get(list_circle_messages_handler).post(send_circle_message_handler),
        )
        .route("/circles/:id/remove", post(remove_circle_member_handler))
        .route(
            "/circles/:id/lanterns",
            get(list_circle_lanterns_handler).post(attach_circle_lantern_handler),
        )
        .route("/circles/:id/bridge-share", post(bridge_share_handler))
        .route("/bridges/introduction", post(create_vouched_intro_handler))
        .route("/bridges/verify-introduction", post(verify_vouched_intro_handler))
        .nest_service("/assets", ServeDir::new("assets"))
        .layer(middleware::from_fn(security_headers))
        .with_state(app_state.clone());

    let p2p_app = Router::new()
        .route("/api/sync", post(sync_messages))
        .route("/api/v1/circle/join", post(p2p_circle_join))
        .route("/api/v1/circle/envelope", post(p2p_circle_envelope))
        .route("/api/v1/circle/sync", post(p2p_circle_sync))
        .layer(DefaultBodyLimit::max(MAX_SYNC_BODY_BYTES))
        .with_state(app_state);

    let ui_addr = SocketAddr::from(([127, 0, 0, 1], 3000));
    println!("✅ UI Live at: http://{} (local only)", ui_addr);
    println!("✅ P2P Sync bound internally on {} (Tor-facing /api/sync only)", p2p_addr);
    println!("---------------------------------------");

    let ui_listener = TcpListener::bind(ui_addr).await?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let mut ui_shutdown = shutdown_rx.clone();
    let mut p2p_shutdown = shutdown_rx;

    tokio::try_join!(
        axum::serve(ui_listener, ui_app).with_graceful_shutdown(async move {
            let _ = ui_shutdown.wait_for(|&v| v).await;
        }),
        axum::serve(p2p_listener, p2p_app).with_graceful_shutdown(async move {
            let _ = p2p_shutdown.wait_for(|&v| v).await;
        }),
    )?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    println!("---------------------------------------");
    println!("💤 HEARTH is resting...");
    println!("---------------------------------------");
}

struct AppState {
    pool: SqlitePool,
    onion_address: String,
    tor_client: TorClient<PreferredRuntime>,
    onion_service: Arc<RunningOnionService>,
    restricted_discovery: bool,
    vault_encrypted: bool,
    signing_key: SigningKey,
    encryption_key: EncSecretKey,
    circle_engine: Arc<tokio::sync::Mutex<circles::CircleEngine>>,
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    onion_address: String,
    peer_id_short: String,
    vault_encrypted: bool,
    restricted_discovery: bool,
    ciphersuite: String,
    peers: Vec<Peer>,
}

#[derive(Template)]
#[template(path = "peer_list.html")]
struct PeerListTemplate {
    peers: Vec<Peer>,
}

#[derive(Template)]
#[template(path = "message_list.html")]
struct MessageListTemplate {
    messages: Vec<Message>,
}

#[derive(FromRow, serde::Serialize, serde::Deserialize, Clone)]
struct Message {
    id: Option<i64>,
    content: String,
    timestamp: String,
    sender_name: String,
    signature: String,
    file_data: Option<Vec<u8>>,
    file_name: Option<String>,
    #[sqlx(default)]
    is_encrypted: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct EncryptedMessage {
    ciphertext: String,
    nonce: String,
    ephemeral_pk: String,
    key_nonce: String,
    recipients: std::collections::HashMap<String, String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct InnerMessage {
    content: String,
    file_name: Option<String>,
    file_data: Option<Vec<u8>>,
}

#[derive(sqlx::FromRow)]
struct MessageGossipRow {
    content: String,
    timestamp: String,
    signature: String,
    file_data: Option<Vec<u8>>,
    file_name: Option<String>,
    #[sqlx(default)]
    is_encrypted: bool,
    author_onion: String,
}

impl Message {
    fn file_data_base64_helper(&self) -> String {
        use base64::prelude::*;
        self.file_data.as_ref()
            .map(|data| BASE64_STANDARD.encode(data))
            .unwrap_or_default()
    }
}

#[derive(FromRow, serde::Serialize, Clone, Debug)]
struct Peer {
    id: i64,
    nickname: String,
    onion_address: String,
    #[sqlx(default)]
    public_key: String,
    #[sqlx(default)]
    signing_public_key: String,
    #[sqlx(default)]
    identity_seq: i64,
}

#[derive(Deserialize)]
struct ConnectPeer {
    nickname: String,
    onion_address: String,
}

async fn index(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let peers = sqlx::query_as::<_, Peer>("SELECT * FROM peers")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    let peer_id_short = {
        let engine = state.circle_engine.lock().await;
        engine.peer_id().chars().take(12).collect::<String>()
    };

    IndexTemplate {
        onion_address: state.onion_address.clone(),
        peer_id_short,
        vault_encrypted: state.vault_encrypted,
        restricted_discovery: state.restricted_discovery,
        ciphersuite: "ML-KEM-768+X25519 · ChaCha20 · ML-DSA-44".to_string(),
        peers,
    }
}

async fn get_peer_list(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let peers = sqlx::query_as::<_, Peer>("SELECT * FROM peers")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();

    PeerListTemplate { peers }
}

async fn connect_peer(
    State(state): State<Arc<AppState>>,
    Form(payload): Form<ConnectPeer>,
) -> impl IntoResponse {
    let nick = payload.nickname.trim();

    if !nick.is_empty() {
        if let Some(onion_addr) = normalize_onion_address(&payload.onion_address) {
            let _ = sqlx::query("INSERT OR IGNORE INTO peers (nickname, onion_address) VALUES (?, ?)")
                .bind(nick)
                .bind(&onion_addr)
                .execute(&state.pool)
                .await;
        } else {
            println!(
                "⚠️ VALIDATION: Rejected invalid onion address: {}",
                payload.onion_address.trim()
            );
        }
    }

    get_peer_list(State(state)).await
}

/// Tor v3 onion address check: exactly 56 base32 characters (`a-z`, `2-7`,
/// either case) followed by `.onion` (case-insensitive).
pub(crate) fn is_valid_onion_address(addr: &str) -> bool {
    if addr.len() != 62 || !addr.is_ascii() {
        return false;
    }
    let (host, suffix) = addr.split_at(56);
    suffix.eq_ignore_ascii_case(".onion")
        && host
            .bytes()
            .all(|b| matches!(b.to_ascii_lowercase(), b'a'..=b'z' | b'2'..=b'7'))
}

/// Trim, lowercase, and validate a Tor v3 onion address, returning its
/// canonical lowercase form for storage and peer/recipient lookups.
fn normalize_onion_address(addr: &str) -> Option<String> {
    let normalized = addr.trim().to_ascii_lowercase();
    is_valid_onion_address(&normalized).then_some(normalized)
}

async fn delete_peer(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> impl IntoResponse {
    let _ = sqlx::query("DELETE FROM peers WHERE id = ?")
        .bind(id)
        .execute(&state.pool)
        .await;
    
    get_peer_list(State(state)).await
}

async fn get_messages(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let messages = sqlx::query_as::<_, Message>(
        r#"
        SELECT id, content, timestamp, 'YOU' as sender_name, signature, file_data, file_name, is_encrypted FROM messages
        UNION ALL
        SELECT pm.id, pm.content, pm.timestamp, p.nickname as sender_name, pm.signature, pm.file_data, pm.file_name, pm.is_encrypted
        FROM peer_messages pm
        JOIN peers p ON pm.peer_id = p.id
        ORDER BY timestamp ASC LIMIT 50
        "#,
    )
    .fetch_all(&state.pool)
    .await;

    let mut decrypted_messages = Vec::new();
    if let Ok(msgs) = messages {
        use base64::prelude::*;
        
        for mut msg in msgs {
            if msg.is_encrypted {
                let decrypted_opt = (|| {
                     let enc_msg: EncryptedMessage = serde_json::from_str(&msg.content).ok()?;
                     let key_nonce_bytes = BASE64_STANDARD.decode(&enc_msg.key_nonce).ok()?;
                     
                     // Handle potential nonce length issues or panic
                     if key_nonce_bytes.len() != 24 { return None; }
                     let key_nonce_arr: [u8; 24] = key_nonce_bytes.try_into().ok()?;
                     let key_nonce = crypto_box::Nonce::from(key_nonce_arr);
                     
                     let eph_pk_bytes = hex::decode(&enc_msg.ephemeral_pk).ok()?;
                     let eph_pk_arr: [u8; 32] = eph_pk_bytes.try_into().ok()?;
                     let eph_pk = EncPublicKey::from(eph_pk_arr);

                     if let Some(enc_key_b64) = enc_msg.recipients.get(&state.onion_address) {
                         let enc_key = BASE64_STANDARD.decode(enc_key_b64).ok()?;
                         
                         // Decrypt Key
                         let my_box = EncBox::new(&eph_pk, &state.encryption_key);
                         let key_bytes_vec = my_box.decrypt(&key_nonce, enc_key.as_slice()).ok()?;
                         if key_bytes_vec.len() != 32 { return None; }
                         let key_bytes = ChaChaKey::from_slice(&key_bytes_vec);

                         // Decrypt Payload
                         let nonce_bytes = BASE64_STANDARD.decode(&enc_msg.nonce).ok()?;
                         if nonce_bytes.len() != 12 { return None; }
                         let nonce = ChaChaNonce::from_slice(&nonce_bytes);
                         let ciphertext = BASE64_STANDARD.decode(&enc_msg.ciphertext).ok()?;

                         let cipher = ChaCha20Poly1305::new(key_bytes);
                         let plaintext = cipher.decrypt(nonce, ciphertext.as_ref()).ok()?;
                         
                         let inner: InnerMessage = serde_json::from_slice(&plaintext).ok()?;
                         Some(inner)
                     } else {
                         None
                     }
                })();

                if let Some(inner) = decrypted_opt {
                    msg.content = inner.content;
                    msg.file_name = inner.file_name;
                    msg.file_data = inner.file_data;
                    msg.is_encrypted = true; // Keep true to show lock icon
                    // Let's prepend a lock icon to clean content to indicate it WAS encrypted
                    // msg.content = format!("🔒 {}", inner.content); 
                } else {
                    msg.content = "🔒 Encrypted Message".to_string();
                }
            }
            decrypted_messages.push(msg);
        }
    }

    MessageListTemplate { messages: decrypted_messages }
}

async fn send_message(
    State(state): State<Arc<AppState>>,
    mut multipart: axum::extract::Multipart,
) -> impl IntoResponse {
    let mut content = String::new();
    let mut file_data: Option<Vec<u8>> = None;
    let mut file_name: Option<String> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_string();
        if name == "content" {
            content = field.text().await.unwrap_or_default();
        } else if name == "attachment" {
            let fname = field.file_name().unwrap_or_default().to_string();
            if !fname.is_empty() {
                let bytes = field.bytes().await.unwrap_or_default();
                if bytes.len() <= 512000 { // 500KB
                    file_name = Some(fname);
                    file_data = Some(bytes.to_vec());
                } else {
                    println!("⚠️ UPLOAD: File too large (> 500KB)");
                }
            }
        }
    }

    if !content.trim().is_empty() || file_data.is_some() {
        use base64::prelude::*;

        // 1. Prepare Inner Message
        let inner = InnerMessage {
            content: content.clone(),
            file_name: file_name.clone(),
            file_data: file_data.clone(),
        };
        let inner_json = serde_json::to_vec(&inner).unwrap();

        // 2. Symmetric Encryption Check
        // We always encrypt now, since keys are established.
        // Generate Payload Key (32 bytes)
        let mut key_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut key_bytes);
        let payload_key = ChaChaKey::from_slice(&key_bytes);
        
        // Generate Payload Nonce (12 bytes for ChaCha20Poly1305)
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let payload_nonce = ChaChaNonce::from_slice(&nonce_bytes);

        // Encrypt Payload
        let cipher = ChaCha20Poly1305::new(payload_key);
        let ciphertext_payload = cipher.encrypt(payload_nonce, inner_json.as_ref()).expect("Encryption failed");

        // 3. Key Encapsulation (Multi-Recipient)
        let mut recipients_map = std::collections::HashMap::new();
        
        // Generate Ephemeral Keypair (once for this message)
        let ephemeral_sk = EncSecretKey::generate(&mut OsRng);
        let ephemeral_pk = ephemeral_sk.public_key();
        
        // Generate Key Encapsulation Nonce (24 bytes for XSalsa20/Box)
        let mut key_enc_nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut key_enc_nonce_bytes);
        let key_enc_nonce = crypto_box::Nonce::from(key_enc_nonce_bytes);

        // Fetch Recipients (All Peers + Self)
        let mut targets = sqlx::query_as::<_, Peer>("SELECT * FROM peers").fetch_all(&state.pool).await.unwrap_or_default();
        targets.push(Peer {
            id: 0,
            nickname: "ME".to_string(),
            onion_address: state.onion_address.clone(),
            public_key: hex::encode(state.encryption_key.public_key().as_bytes()),
            signing_public_key: hex::encode(state.signing_key.verifying_key().to_bytes()),
            identity_seq: 1,
        });

        for peer in targets {
            if peer.public_key.is_empty() { continue; }
            if let Ok(pk_bytes) = hex::decode(&peer.public_key) {
                if let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes.as_slice()) {
                    let peer_pk = EncPublicKey::from(pk_arr);
                    // Encrypt the SYMMETRIC KEY 'key_bytes' using Peer's Public Key + Ephemeral SK
                    let peer_box = EncBox::new(&peer_pk, &ephemeral_sk);
                    if let Ok(encrypted_key) = peer_box.encrypt(&key_enc_nonce, key_bytes.as_slice()) {
                         recipients_map.insert(peer.onion_address, BASE64_STANDARD.encode(encrypted_key));
                    }
                }
            }
        }

        let encrypted_msg = EncryptedMessage {
            ciphertext: BASE64_STANDARD.encode(ciphertext_payload),
            nonce: BASE64_STANDARD.encode(nonce_bytes),
            ephemeral_pk: hex::encode(ephemeral_pk.as_bytes()),
            key_nonce: BASE64_STANDARD.encode(key_enc_nonce_bytes),
            recipients: recipients_map,
        };

        let final_content = serde_json::to_string(&encrypted_msg).unwrap();
        let timestamp = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();

        // Sign the encrypted payload along with author, timestamp, and metadata
        let sig_hex = sign_message_record(
            &state.signing_key,
            &state.onion_address,
            &final_content,
            &timestamp,
            true,
            None,
            None,
        );

        let result = sqlx::query("INSERT INTO messages (content, signature, timestamp, file_data, file_name, is_encrypted) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(final_content)
            .bind(sig_hex)
            .bind(timestamp)
            .bind(None::<Vec<u8>>) // Clear plaintext metadata
            .bind(None::<String>)
            .bind(true)
            .execute(&state.pool)
            .await;

        match result {
            Ok(_) => println!("✅ MESSAGE: Sent encrypted message"),
            Err(e) => println!("❌ MESSAGE: Failed to save: {}", e),
        }
    }
    ""
}

pub(crate) fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

pub(crate) fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

pub(crate) fn decode_hex_64(s: &str) -> Option<[u8; 64]> {
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

pub(crate) fn parse_verifying_key(hex_pk: &str) -> Result<VerifyingKey, &'static str> {
    let pk_bytes = decode_hex_32(hex_pk).ok_or("invalid signing public key hex/length")?;
    VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid ed25519 verifying key")
}

#[derive(serde::Deserialize, serde::Serialize, Clone, Debug, PartialEq, Eq)]
struct IdentityCard {
    onion_address: String,
    signing_public_key: String,
    encryption_public_key: String,
    seq: u64,
    signature: String,
}

impl IdentityCard {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(IDENTITY_CARD_DOMAIN);
        push_len_prefixed(&mut buf, self.onion_address.as_bytes());
        push_len_prefixed(&mut buf, self.signing_public_key.as_bytes());
        push_len_prefixed(&mut buf, self.encryption_public_key.as_bytes());
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf
    }

    fn sign(
        onion_address: &str,
        signing_key: &SigningKey,
        encryption_pk_bytes: &[u8; 32],
        seq: u64,
    ) -> Self {
        let mut card = Self {
            onion_address: onion_address.trim().to_ascii_lowercase(),
            signing_public_key: hex::encode(signing_key.verifying_key().to_bytes()),
            encryption_public_key: hex::encode(encryption_pk_bytes),
            seq,
            signature: String::new(),
        };
        let sig = signing_key.sign(&card.canonical_bytes()).to_bytes();
        card.signature = hex::encode(sig);
        card
    }

    fn verify(&self) -> Result<VerifyingKey, &'static str> {
        if !is_valid_onion_address(&self.onion_address)
            || self.onion_address != self.onion_address.to_ascii_lowercase()
        {
            return Err("invalid or non-canonical onion address in identity card");
        }
        if self.seq == 0 {
            return Err("identity card sequence must be >= 1");
        }
        let verifying_key = parse_verifying_key(&self.signing_public_key)?;
        if decode_hex_32(&self.encryption_public_key).is_none() {
            return Err("invalid encryption public key in identity card");
        }
        let sig_bytes = decode_hex_64(&self.signature).ok_or("invalid identity card signature hex")?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(&self.canonical_bytes(), &signature)
            .map_err(|_| "identity card signature verification failed")?;
        Ok(verifying_key)
    }
}

fn message_canonical_bytes(
    author_onion: &str,
    content: &str,
    timestamp: &str,
    is_encrypted: bool,
    file_name: Option<&str>,
    file_data_base64: Option<&str>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(content.len() + 128);
    buf.extend_from_slice(MESSAGE_SIG_DOMAIN);
    push_len_prefixed(&mut buf, author_onion.as_bytes());
    push_len_prefixed(&mut buf, content.as_bytes());
    push_len_prefixed(&mut buf, timestamp.as_bytes());
    buf.push(u8::from(is_encrypted));
    match file_name {
        Some(name) => {
            buf.push(1);
            push_len_prefixed(&mut buf, name.as_bytes());
        }
        None => buf.push(0),
    }
    match file_data_base64 {
        Some(b64) => {
            buf.push(1);
            push_len_prefixed(&mut buf, b64.as_bytes());
        }
        None => buf.push(0),
    }
    buf
}

fn sign_message_record(
    signing_key: &SigningKey,
    author_onion: &str,
    content: &str,
    timestamp: &str,
    is_encrypted: bool,
    file_name: Option<&str>,
    file_data_base64: Option<&str>,
) -> String {
    let canonical = message_canonical_bytes(
        author_onion,
        content,
        timestamp,
        is_encrypted,
        file_name,
        file_data_base64,
    );
    hex::encode(signing_key.sign(&canonical).to_bytes())
}

fn verify_message_record(verifying_key: &VerifyingKey, msg: &MessageSync) -> Result<(), &'static str> {
    if !is_valid_onion_address(&msg.author_onion)
        || msg.author_onion != msg.author_onion.to_ascii_lowercase()
    {
        return Err("invalid author onion address");
    }
    let sig_bytes = decode_hex_64(&msg.signature).ok_or("invalid message signature hex")?;
    let signature = Signature::from_bytes(&sig_bytes);
    let canonical = message_canonical_bytes(
        &msg.author_onion,
        &msg.content,
        &msg.timestamp,
        msg.is_encrypted,
        msg.file_name.as_deref(),
        msg.file_data_base64.as_deref(),
    );
    verifying_key
        .verify_strict(&canonical, &signature)
        .map_err(|_| "message signature verification failed")
}

#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
struct MessageSync {
    content: String,
    timestamp: String,
    signature: String,
    file_data_base64: Option<String>,
    file_name: Option<String>,
    author_onion: String,
    is_encrypted: bool,
}

#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
struct SyncPayload {
    identity_card: IdentityCard,
    messages: Vec<MessageSync>,
    payload_signature: String,
}

impl SyncPayload {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(SYNC_PAYLOAD_DOMAIN);
        let card_bytes = self.identity_card.canonical_bytes();
        push_len_prefixed(&mut buf, &card_bytes);
        push_len_prefixed(&mut buf, self.identity_card.signature.as_bytes());
        buf.extend_from_slice(&(self.messages.len() as u32).to_be_bytes());
        for msg in &self.messages {
            let msg_bytes = message_canonical_bytes(
                &msg.author_onion,
                &msg.content,
                &msg.timestamp,
                msg.is_encrypted,
                msg.file_name.as_deref(),
                msg.file_data_base64.as_deref(),
            );
            push_len_prefixed(&mut buf, &msg_bytes);
            push_len_prefixed(&mut buf, msg.signature.as_bytes());
        }
        buf
    }

    fn sign(identity_card: IdentityCard, messages: Vec<MessageSync>, signing_key: &SigningKey) -> Self {
        let mut payload = Self {
            identity_card,
            messages,
            payload_signature: String::new(),
        };
        let sig = signing_key.sign(&payload.canonical_bytes()).to_bytes();
        payload.payload_signature = hex::encode(sig);
        payload
    }

    fn verify(&self) -> Result<VerifyingKey, &'static str> {
        let verifying_key = self.identity_card.verify()?;
        let sig_bytes =
            decode_hex_64(&self.payload_signature).ok_or("invalid sync payload signature hex")?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(&self.canonical_bytes(), &signature)
            .map_err(|_| "sync payload signature verification failed")?;
        Ok(verifying_key)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SyncStats {
    accepted: usize,
    rejected: usize,
}

/// Verify caller identity card, enforce strict key pinning for known peers only
/// (no open auto-discovery), verify every message signature, and store valid messages.
async fn process_incoming_sync(
    pool: &SqlitePool,
    my_onion: &str,
    payload: &SyncPayload,
    expected_sender_onion: Option<&str>,
) -> Result<SyncStats, &'static str> {
    use base64::prelude::*;

    // 1. Verify self-signed IdentityCard and signed SyncPayload envelope
    payload.verify()?;

    let sender_onion = &payload.identity_card.onion_address;
    if let Some(expected) = expected_sender_onion {
        if sender_onion != expected {
            return Err("identity card onion address does not match dialed peer");
        }
    }

    // 2. Caller MUST already be an explicitly added peer (no open auto-discovery)
    let sender_peer = sqlx::query_as::<_, Peer>("SELECT * FROM peers WHERE onion_address = ?")
        .bind(sender_onion)
        .fetch_optional(pool)
        .await
        .map_err(|_| "database error looking up peer")?
        .ok_or("unknown peer rejected")?;

    // 3. Enforce strict Ed25519 signing key pinning + monotonic sequence numbers
    let card = &payload.identity_card;
    if sender_peer.signing_public_key.is_empty() {
        // Trust-On-First-Use (TOFU) pin on first verified IdentityCard
        sqlx::query(
            "UPDATE peers SET signing_public_key = ?, public_key = ?, identity_seq = ? WHERE id = ?",
        )
        .bind(&card.signing_public_key)
        .bind(&card.encryption_public_key)
        .bind(card.seq as i64)
        .bind(sender_peer.id)
        .execute(pool)
        .await
        .map_err(|_| "database error pinning peer identity")?;
    } else {
        if sender_peer.signing_public_key != card.signing_public_key {
            return Err("pinned signing key mismatch (possible impersonation)");
        }
        let stored_seq = sender_peer.identity_seq.max(0) as u64;
        if card.seq < stored_seq {
            return Err("stale identity card sequence");
        } else if card.seq == stored_seq {
            if sender_peer.public_key != card.encryption_public_key {
                return Err("encryption key mismatch at same identity sequence");
            }
        } else {
            // Authenticated encryption key rotation signed by the pinned Ed25519 key
            sqlx::query("UPDATE peers SET public_key = ?, identity_seq = ? WHERE id = ?")
                .bind(&card.encryption_public_key)
                .bind(card.seq as i64)
                .bind(sender_peer.id)
                .execute(pool)
                .await
                .map_err(|_| "database error rotating peer encryption key")?;
        }
    }

    // 4. Verify and store messages only from known, key-pinned peers
    let mut stats = SyncStats::default();
    for msg in &payload.messages {
        if msg.author_onion == my_onion {
            continue;
        }

        if !is_valid_onion_address(&msg.author_onion)
            || msg.author_onion != msg.author_onion.to_ascii_lowercase()
        {
            stats.rejected += 1;
            continue;
        }

        let author_peer = sqlx::query_as::<_, Peer>("SELECT * FROM peers WHERE onion_address = ?")
            .bind(&msg.author_onion)
            .fetch_optional(pool)
            .await
            .unwrap_or(None);

        let Some(author_peer) = author_peer else {
            // Do NOT auto-create peers from gossip
            stats.rejected += 1;
            continue;
        };

        if author_peer.signing_public_key.is_empty() {
            stats.rejected += 1;
            continue;
        }

        let Ok(author_vk) = parse_verifying_key(&author_peer.signing_public_key) else {
            stats.rejected += 1;
            continue;
        };

        if verify_message_record(&author_vk, msg).is_err() {
            println!(
                "🚨 SECURITY: Rejected message with invalid signature claiming author {}",
                msg.author_onion
            );
            stats.rejected += 1;
            continue;
        }

        let file_data = msg
            .file_data_base64
            .as_ref()
            .and_then(|b64| BASE64_STANDARD.decode(b64).ok());

        let res = sqlx::query(
            "INSERT OR IGNORE INTO peer_messages (peer_id, content, signature, timestamp, file_data, file_name, is_encrypted) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(author_peer.id)
        .bind(&msg.content)
        .bind(&msg.signature)
        .bind(&msg.timestamp)
        .bind(file_data)
        .bind(&msg.file_name)
        .bind(msg.is_encrypted)
        .execute(pool)
        .await;

        if res.is_ok() {
            stats.accepted += 1;
        } else {
            stats.rejected += 1;
        }
    }

    Ok(stats)
}

async fn build_sync_payload(
    pool: &SqlitePool,
    my_onion: &str,
    signing_key: &SigningKey,
    encryption_key: &EncSecretKey,
) -> SyncPayload {
    use base64::prelude::*;

    let gossip_messages = sqlx::query_as::<_, MessageGossipRow>(
        r#"
        SELECT content, timestamp, signature, file_data, file_name, is_encrypted, ? as author_onion
        FROM messages
        UNION ALL
        SELECT pm.content, pm.timestamp, pm.signature, pm.file_data, pm.file_name, pm.is_encrypted, p.onion_address as author_onion
        FROM peer_messages pm
        JOIN peers p ON pm.peer_id = p.id
        ORDER BY timestamp DESC LIMIT 50
        "#,
    )
    .bind(my_onion)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let sync_messages: Vec<MessageSync> = gossip_messages
        .into_iter()
        .map(|m| MessageSync {
            content: m.content,
            timestamp: m.timestamp,
            signature: m.signature,
            file_data_base64: m.file_data.map(|d| BASE64_STANDARD.encode(d)),
            file_name: m.file_name,
            author_onion: m.author_onion,
            is_encrypted: m.is_encrypted,
        })
        .collect();

    let card = IdentityCard::sign(
        my_onion,
        signing_key,
        encryption_key.public_key().as_bytes(),
        1,
    );
    SyncPayload::sign(card, sync_messages, signing_key)
}

async fn sync_messages(
    State(state): State<Arc<AppState>>,
    axum::Json(payload): axum::Json<SyncPayload>,
) -> Result<axum::Json<SyncPayload>, StatusCode> {
    if let Err(reason) =
        process_incoming_sync(&state.pool, &state.onion_address, &payload, None).await
    {
        println!(
            "🚨 SECURITY: Rejected incoming /api/sync from {}: {}",
            payload.identity_card.onion_address, reason
        );
        return Err(StatusCode::FORBIDDEN);
    }

    let response_payload = build_sync_payload(
        &state.pool,
        &state.onion_address,
        &state.signing_key,
        &state.encryption_key,
    )
    .await;

    Ok(axum::Json(response_payload))
}

// --- Multi-Circle & MemberVouch HTTP Handlers ---

#[derive(serde::Serialize)]
struct CircleWithMembers {
    #[serde(flatten)]
    circle: circles::CircleSummary,
    members: Vec<circles::CircleMemberInfo>,
}

#[derive(Deserialize)]
struct CreateCircleInput {
    name: String,
    display_name: String,
}

#[derive(Deserialize)]
struct CreateInviteInput {
    ttl_secs: Option<i64>,
}

#[derive(serde::Serialize)]
struct CreateInviteOutput {
    invite_uri: String,
    expires_at: i64,
    vouched_by: String,
}

#[derive(Deserialize)]
struct JoinCircleInput {
    invite_uri: String,
    display_name: String,
}

#[derive(Deserialize)]
struct SendCircleMessageInput {
    author_name: String,
    content: String,
    #[serde(default)]
    shareable: bool,
}

#[derive(Deserialize)]
struct RemoveCircleMemberInput {
    peer_id: String,
}

async fn tor_post_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    tor_client: &TorClient<PreferredRuntime>,
    peer_onion: &str,
    path: &str,
    payload: &Req,
) -> Result<Resp, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let body = serde_json::to_string(payload).map_err(|e| e.to_string())?;
    let mut stream = tor_client
        .connect((peer_onion.to_string(), 80))
        .await
        .map_err(|e| format!("Tor connect failed: {e}"))?;

    let request = format!(
        "POST {path} HTTP/1.1\r\n\
        Host: {peer_onion}\r\n\
        Content-Type: application/json\r\n\
        Content-Length: {}\r\n\
        Connection: close\r\n\
        \r\n\
        {body}",
        body.len()
    );

    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("Tor write failed: {e}"))?;

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .await
        .map_err(|e| format!("Tor read failed: {e}"))?;

    if !response.starts_with("HTTP/1.1 200") && !response.starts_with("HTTP/1.0 200") {
        let status_line = response.lines().next().unwrap_or("empty response");
        return Err(format!("peer rejected request: {status_line}"));
    }

    let json_start = response
        .find("\r\n\r\n")
        .ok_or("malformed HTTP response from peer")?;
    serde_json::from_str::<Resp>(&response[json_start + 4..])
        .map_err(|e| format!("invalid JSON from peer: {e}"))
}

async fn fanout_circle_envelope(
    state: Arc<AppState>,
    circle_id: String,
    envelope: circles::CircleEnvelopeWire,
) {
    let my_onion = state.onion_address.clone();
    let members = circles::CircleEngine::list_members(&state.pool, &circle_id)
        .await
        .unwrap_or_default();

    for member in members {
        if member.status != "active" || member.onion_address == my_onion {
            continue;
        }
        let tor = state.tor_client.clone();
        let env = envelope.clone();
        let target = member.onion_address;
        tokio::spawn(async move {
            let _ = tor_post_json::<_, serde_json::Value>(
                &tor,
                &target,
                "/api/v1/circle/envelope",
                &env,
            )
            .await;
        });
    }
}

async fn list_circles_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<CircleWithMembers>>, (StatusCode, String)> {
    let summaries = circles::CircleEngine::list_circles(&state.pool)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let mut out = Vec::with_capacity(summaries.len());
    for circle in summaries {
        let members = circles::CircleEngine::list_members(&state.pool, &circle.circle_id)
            .await
            .unwrap_or_default();
        out.push(CircleWithMembers { circle, members });
    }
    Ok(Json(out))
}

async fn create_circle_handler(
    State(state): State<Arc<AppState>>,
    Json(input): Json<CreateCircleInput>,
) -> Result<Json<circles::CircleSummary>, (StatusCode, String)> {
    let mut engine = state.circle_engine.lock().await;
    let summary = engine
        .create_circle(&state.pool, &input.name, &input.display_name)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(summary))
}

async fn create_circle_invite_handler(
    State(state): State<Arc<AppState>>,
    Path(circle_id): Path<String>,
    Json(input): Json<CreateInviteInput>,
) -> Result<Json<CreateInviteOutput>, (StatusCode, String)> {
    let tor_pair = if state.restricted_discovery {
        Some(tor_auth::generate_client_auth_keypair())
    } else {
        None
    };

    let (invite, invite_uri) = {
        let engine = state.circle_engine.lock().await;
        let ttl = input.ttl_secs.unwrap_or(86_400);
        engine
            .create_invite(
                &state.pool,
                &circle_id,
                ttl,
                tor_pair.as_ref().map(|(sk, _)| sk.clone()),
            )
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };

    if let Some((_, pk_str)) = tor_pair {
        let invite_id = circles::derive_invite_id(&invite.invite_secret);
        let slug = tor_auth::invite_auth_slug(&invite_id);
        tor_auth::authorize_client(&state.pool, &slug, "", &circle_id, &pk_str)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let _ = tor_auth::reload_onion_service_auth(
            &state.pool,
            &state.onion_service,
            state.restricted_discovery,
        )
        .await;
    }

    Ok(Json(CreateInviteOutput {
        invite_uri,
        expires_at: invite.expires_at,
        vouched_by: invite.inviter_peer_id,
    }))
}

async fn join_circle_handler(
    State(state): State<Arc<AppState>>,
    Json(input): Json<JoinCircleInput>,
) -> Result<Json<circles::CircleSummary>, (StatusCode, String)> {
    let invite = circles::CircleInvite::decode_uri(&input.invite_uri)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    if let Some(ref tor_sk_hex) = invite.tor_client_auth_sk_hex {
        tor_auth::install_client_discovery_secret(
            &state.tor_client,
            &invite.inviter_onion,
            tor_sk_hex,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    }

    let join_req = {
        let mut engine = state.circle_engine.lock().await;
        engine
            .build_join_request(&invite, &input.display_name)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };

    let join_resp: circles::CircleJoinResponse = tor_post_json(
        &state.tor_client,
        &invite.inviter_onion,
        "/api/v1/circle/join",
        &join_req,
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;

    let summary = {
        let mut engine = state.circle_engine.lock().await;
        engine
            .complete_join(&state.pool, &invite, &join_resp)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };

    Ok(Json(summary))
}

async fn list_circle_messages_handler(
    State(state): State<Arc<AppState>>,
    Path(circle_id): Path<String>,
) -> Result<Json<Vec<circles::CircleMessageRecord>>, (StatusCode, String)> {
    let engine = state.circle_engine.lock().await;
    let msgs = engine
        .list_messages(&state.pool, &circle_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(msgs))
}

async fn send_circle_message_handler(
    State(state): State<Arc<AppState>>,
    Path(circle_id): Path<String>,
    Json(input): Json<SendCircleMessageInput>,
) -> Result<Json<circles::CircleMessageRecord>, (StatusCode, String)> {
    let (env, record) = {
        let mut engine = state.circle_engine.lock().await;
        engine
            .send_message(
                &state.pool,
                &circle_id,
                &input.author_name,
                &input.content,
                input.shareable,
            )
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };

    // Envelopes are also reconciled via the 30s batched Circle sync worker for offline resilience
    fanout_circle_envelope(state, circle_id, env).await;
    Ok(Json(record))
}

async fn remove_circle_member_handler(
    State(state): State<Arc<AppState>>,
    Path(circle_id): Path<String>,
    Json(input): Json<RemoveCircleMemberInput>,
) -> Result<StatusCode, (StatusCode, String)> {
    let commit_env = {
        let mut engine = state.circle_engine.lock().await;
        engine
            .remove_member(&state.pool, &circle_id, &input.peer_id)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };

    let _ = tor_auth::revoke_peer_clients(&state.pool, &input.peer_id).await;
    let _ = tor_auth::reload_onion_service_auth(
        &state.pool,
        &state.onion_service,
        state.restricted_discovery,
    )
    .await;

    fanout_circle_envelope(state, circle_id, commit_env).await;
    Ok(StatusCode::OK)
}

async fn p2p_circle_join(
    State(state): State<Arc<AppState>>,
    Json(req): Json<circles::CircleJoinRequest>,
) -> Result<Json<circles::CircleJoinResponse>, StatusCode> {
    let resp = {
        let mut engine = state.circle_engine.lock().await;
        match engine.accept_join_request(&state.pool, &req).await {
            Ok(resp) => resp,
            Err(reason) => {
                println!(
                    "🚨 SECURITY: Rejected /api/v1/circle/join from {}: {}",
                    req.invitee_onion, reason
                );
                return Err(StatusCode::FORBIDDEN);
            }
        }
    };

    // Bind the redeemed invite's Tor client auth key to the new member's peer_id
    let invite_id = circles::derive_invite_id(&req.invite_secret);
    let slug = tor_auth::invite_auth_slug(&invite_id);
    let _ = tor_auth::bind_client_peer(&state.pool, &slug, &req.invitee_peer_id).await;

    // Fan out the MLS Add Commit to existing Circle members so they advance epochs
    fanout_circle_envelope(state, resp.circle_id.clone(), resp.commit_envelope.clone()).await;
    Ok(Json(resp))
}

async fn p2p_circle_envelope(
    State(state): State<Arc<AppState>>,
    Json(env): Json<circles::CircleEnvelopeWire>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let mut engine = state.circle_engine.lock().await;
    match engine.process_envelope(&state.pool, &env).await {
        Ok(_) => Ok(Json(serde_json::json!({ "status": "ok" }))),
        Err(reason) => {
            println!(
                "🚨 SECURITY: Rejected /api/v1/circle/envelope for circle {}: {}",
                env.circle_id, reason
            );
            Err(StatusCode::FORBIDDEN)
        }
    }
}

async fn p2p_circle_sync(
    State(state): State<Arc<AppState>>,
    Json(req): Json<circles::CircleBatchSyncRequest>,
) -> Result<Json<circles::CircleBatchSyncResponse>, StatusCode> {
    let mut engine = state.circle_engine.lock().await;
    match engine.handle_batch_sync(&state.pool, &req).await {
        Ok(resp) => Ok(Json(resp)),
        Err(reason) => {
            println!(
                "🚨 SECURITY: Rejected /api/v1/circle/sync from {}: {}",
                req.sender_peer_id, reason
            );
            Err(StatusCode::FORBIDDEN)
        }
    }
}

// --- Lantern & Bridge Handlers ---

#[derive(Deserialize)]
struct AttachLanternInput {
    onion_address: String,
    #[serde(default)]
    auth_credential: String,
}

#[derive(Deserialize)]
struct BridgeShareInput {
    source_envelope_id: String,
    target_circle_id: String,
    bridger_name: String,
    #[serde(default = "default_true")]
    include_author: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct CreateIntroInput {
    source_circle_id: String,
    introduced_peer_id: String,
    #[serde(default)]
    note: String,
    ttl_secs: Option<i64>,
}

#[derive(serde::Serialize)]
struct CreateIntroOutput {
    intro_uri: String,
    expires_at: i64,
    vouched_by: String,
}

#[derive(Deserialize)]
struct VerifyIntroInput {
    intro_uri: String,
}

async fn list_circle_lanterns_handler(
    State(state): State<Arc<AppState>>,
    Path(circle_id): Path<String>,
) -> Result<Json<Vec<lantern::CircleLanternRecord>>, (StatusCode, String)> {
    let list = lantern::list_circle_lanterns(&state.pool, &circle_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(list))
}

async fn attach_circle_lantern_handler(
    State(state): State<Arc<AppState>>,
    Path(circle_id): Path<String>,
    Json(input): Json<AttachLanternInput>,
) -> Result<Json<lantern::CircleLanternRecord>, (StatusCode, String)> {
    let rec = lantern::attach_lantern_to_circle(
        &state.pool,
        &circle_id,
        &input.onion_address,
        &input.auth_credential,
    )
    .await
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(rec))
}

async fn bridge_share_handler(
    State(state): State<Arc<AppState>>,
    Path(source_circle_id): Path<String>,
    Json(input): Json<BridgeShareInput>,
) -> Result<Json<circles::CircleMessageRecord>, (StatusCode, String)> {
    let (env, record, _) = {
        let mut engine = state.circle_engine.lock().await;
        engine
            .bridge_share_message(
                &state.pool,
                &source_circle_id,
                &input.source_envelope_id,
                &input.target_circle_id,
                &input.bridger_name,
                input.include_author,
            )
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };

    fanout_circle_envelope(state, input.target_circle_id, env).await;
    Ok(Json(record))
}

async fn create_vouched_intro_handler(
    State(state): State<Arc<AppState>>,
    Json(input): Json<CreateIntroInput>,
) -> Result<Json<CreateIntroOutput>, (StatusCode, String)> {
    let engine = state.circle_engine.lock().await;
    let ttl = input.ttl_secs.unwrap_or(86_400 * 7);
    let (intro, intro_uri) = engine
        .create_vouched_introduction(
            &state.pool,
            &input.source_circle_id,
            &input.introduced_peer_id,
            &input.note,
            ttl,
        )
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(CreateIntroOutput {
        intro_uri,
        expires_at: intro.expires_at,
        vouched_by: intro.vouched_by_peer_id,
    }))
}

async fn verify_vouched_intro_handler(
    Json(input): Json<VerifyIntroInput>,
) -> Result<Json<bridges::VouchedIntroduction>, (StatusCode, String)> {
    let intro = bridges::VouchedIntroduction::decode_uri(&input.intro_uri)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let now = chrono::Utc::now().timestamp();
    intro
        .verify(now)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(intro))
}

// --- Zero-Knowledge Lantern Relay Daemon (`--mode lantern`) ---

async fn lantern_push_endpoint(
    State(pool): State<SqlitePool>,
    Json(req): Json<lantern::LanternPushRequest>,
) -> Result<Json<lantern::LanternPushResponse>, StatusCode> {
    let now = chrono::Utc::now().timestamp();
    match lantern::handle_lantern_push(&pool, &req, now).await {
        Ok(resp) => Ok(Json(resp)),
        Err(reason) => {
            println!("🚨 LANTERN: Rejected push for {}: {}", req.circle_tag, reason);
            Err(StatusCode::FORBIDDEN)
        }
    }
}

async fn lantern_pull_endpoint(
    State(pool): State<SqlitePool>,
    Json(req): Json<lantern::LanternPullRequest>,
) -> Result<Json<lantern::LanternPullResponse>, StatusCode> {
    let now = chrono::Utc::now().timestamp();
    match lantern::handle_lantern_pull(&pool, &req, now).await {
        Ok(resp) => Ok(Json(resp)),
        Err(reason) => {
            println!("🚨 LANTERN: Rejected pull for {}: {}", req.circle_tag, reason);
            Err(StatusCode::FORBIDDEN)
        }
    }
}

async fn run_lantern_relay() -> anyhow::Result<()> {
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect("sqlite://lantern.db?mode=rwc")
        .await?;
    lantern::init_lantern_relay_tables(&pool).await?;

    println!("---------------------------------------");
    println!("🏮 HEARTH LANTERN — ZERO-KNOWLEDGE RELAY");
    println!("---------------------------------------");
    println!("✅ Mounted ./lantern.db (opaque encrypted blobs only; zero MLS keys)");
    println!("🧅 Bootstrapping Tor...");

    let tor_client = TorClient::create_bootstrapped(TorClientConfig::default()).await?;
    let onion_config = tor_hsservice::config::OnionServiceConfigBuilder::default()
        .nickname("hearth-lantern".parse().unwrap())
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to build lantern onion config: {e}"))?;

    let (onion_service, mut rend_requests) = tor_client.launch_onion_service(onion_config)?;
    let onion_address = onion_service
        .onion_name()
        .map(|n| n.to_string().to_ascii_lowercase())
        .unwrap_or_else(|| "Generating...".to_string());

    let p2p_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let p2p_addr = p2p_listener.local_addr()?;

    tokio::spawn(async move {
        while let Some(rend_request) = rend_requests.next().await {
            let p2p_addr = p2p_addr;
            tokio::spawn(async move {
                if let Ok(mut stream_requests) = rend_request.accept().await {
                    while let Some(stream_request) = stream_requests.next().await {
                        let p2p_addr = p2p_addr;
                        tokio::spawn(async move {
                            if let Ok(mut tor_stream) =
                                stream_request.accept(Connected::new_empty()).await
                            {
                                if let Ok(mut local_stream) =
                                    tokio::net::TcpStream::connect(p2p_addr).await
                                {
                                    let _ = tokio::io::copy_bidirectional(
                                        &mut tor_stream,
                                        &mut local_stream,
                                    )
                                    .await;
                                }
                            }
                        });
                    }
                }
            });
        }
    });

    println!("---------------------------------------");
    println!("🏮 Lantern Onion Address: {}", onion_address);
    println!("   Attach this address to any Hearth Circle for offline relay.");
    println!("---------------------------------------");

    let lantern_app = Router::new()
        .route("/api/v1/lantern/push", post(lantern_push_endpoint))
        .route("/api/v1/lantern/pull", post(lantern_pull_endpoint))
        .layer(DefaultBodyLimit::max(MAX_SYNC_BODY_BYTES))
        .with_state(pool);

    axum::serve(p2p_listener, lantern_app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 56 base32 chars, the length of a real Tor v3 onion host.
    const HOST: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd";
    const HOST_B: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad";
    const HOST_C: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbd";

    async fn test_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        init_db(&pool).await.expect("init_db");
        pool
    }

    fn keypair(seed: u8) -> (SigningKey, EncSecretKey) {
        (SigningKey::from_bytes(&[seed; 32]), EncSecretKey::from([seed.wrapping_add(100); 32]))
    }

    #[test]
    fn accepts_v3_address() {
        assert_eq!(HOST.len(), 56);
        assert!(is_valid_onion_address(&format!("{HOST}.onion")));
        assert!(is_valid_onion_address(&format!("{}.onion", HOST.to_uppercase())));
        assert!(is_valid_onion_address(&format!("{}.ONION", HOST.to_uppercase())));
    }

    #[test]
    fn normalizes_to_canonical_lowercase() {
        let canonical = format!("{HOST}.onion");
        assert_eq!(
            normalize_onion_address(&format!("  {}.ONION \n", HOST.to_uppercase())),
            Some(canonical)
        );
        assert_eq!(normalize_onion_address("not-an-onion"), None);
    }

    #[test]
    fn rejects_wrong_length_or_suffix() {
        assert!(!is_valid_onion_address(""));
        assert!(!is_valid_onion_address(".onion"));
        assert!(!is_valid_onion_address(HOST));
        assert!(!is_valid_onion_address(&format!("{}.onion", &HOST[..16]))); // v2-length
        assert!(!is_valid_onion_address(&format!("{HOST}a.onion")));
        assert!(!is_valid_onion_address(&format!("{HOST}.com")));
    }

    #[test]
    fn rejects_non_base32_characters() {
        // '0', '1', '8', '9' are not base32; neither are symbols or spaces.
        for bad in ['0', '1', '8', '9', '!', ' ', '/', '.', '-'] {
            let mut host: String = HOST[..55].to_string();
            host.push(bad);
            assert!(!is_valid_onion_address(&format!("{host}.onion")), "accepted {bad:?}");
        }
    }

    #[test]
    fn identity_card_sign_and_verify_rejects_tampering() {
        let (sk, enc) = keypair(1);
        let onion = format!("{HOST}.onion");
        let card = IdentityCard::sign(&onion, &sk, enc.public_key().as_bytes(), 1);
        assert!(card.verify().is_ok());

        let mut tampered_enc = card.clone();
        tampered_enc.encryption_public_key = hex::encode([9u8; 32]);
        assert!(tampered_enc.verify().is_err());

        let mut tampered_seq = card.clone();
        tampered_seq.seq = 2;
        assert!(tampered_seq.verify().is_err());

        let zero_seq = IdentityCard::sign(&onion, &sk, enc.public_key().as_bytes(), 0);
        assert!(zero_seq.verify().is_err());
    }

    #[test]
    fn message_signature_binds_content_timestamp_and_author() {
        let (sk, _) = keypair(2);
        let vk = sk.verifying_key();
        let author = format!("{HOST}.onion");
        let ts = "2026-12-19 00:00:00".to_string();
        let content = "{\"ciphertext\":\"abc\"}".to_string();
        let sig = sign_message_record(&sk, &author, &content, &ts, true, None, None);

        let msg = MessageSync {
            content,
            timestamp: ts,
            signature: sig,
            file_data_base64: None,
            file_name: None,
            author_onion: author,
            is_encrypted: true,
        };
        assert!(verify_message_record(&vk, &msg).is_ok());

        let mut bad_content = msg.clone();
        bad_content.content.push('x');
        assert!(verify_message_record(&vk, &bad_content).is_err());

        let mut bad_ts = msg.clone();
        bad_ts.timestamp = "2026-12-19 00:00:01".to_string();
        assert!(verify_message_record(&vk, &bad_ts).is_err());

        let mut bad_enc_flag = msg.clone();
        bad_enc_flag.is_encrypted = false;
        assert!(verify_message_record(&vk, &bad_enc_flag).is_err());

        let mut bad_author = msg.clone();
        bad_author.author_onion = format!("{HOST_B}.onion");
        assert!(verify_message_record(&vk, &bad_author).is_err());
    }

    #[tokio::test]
    async fn sync_rejects_unknown_peer_and_never_auto_discovers() {
        let pool = test_pool().await;
        let my_onion = format!("{HOST}.onion");
        let stranger_onion = format!("{HOST_B}.onion");
        let (stranger_sk, stranger_enc) = keypair(10);

        let card = IdentityCard::sign(&stranger_onion, &stranger_sk, stranger_enc.public_key().as_bytes(), 1);
        let payload = SyncPayload::sign(card, vec![], &stranger_sk);

        let res = process_incoming_sync(&pool, &my_onion, &payload, None).await;
        assert_eq!(res, Err("unknown peer rejected"));

        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM peers")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count.0, 0);
    }

    #[tokio::test]
    async fn sync_pins_identity_and_blocks_impersonation_overwrite() {
        let pool = test_pool().await;
        let my_onion = format!("{HOST}.onion");
        let alice_onion = format!("{HOST_B}.onion");
        let (alice_sk, alice_enc_1) = keypair(20);
        let (_, alice_enc_2) = keypair(21);
        let (attacker_sk, attacker_enc) = keypair(99);

        sqlx::query("INSERT INTO peers (nickname, onion_address) VALUES (?, ?)")
            .bind("Alice")
            .bind(&alice_onion)
            .execute(&pool)
            .await
            .unwrap();

        // First contact pins Alice's Ed25519 signing key + X25519 encryption key
        let card1 = IdentityCard::sign(&alice_onion, &alice_sk, alice_enc_1.public_key().as_bytes(), 1);
        let payload1 = SyncPayload::sign(card1.clone(), vec![], &alice_sk);
        assert!(process_incoming_sync(&pool, &my_onion, &payload1, None).await.is_ok());

        // Attacker with different signing key tries to overwrite Alice's public key
        let fake_card = IdentityCard::sign(&alice_onion, &attacker_sk, attacker_enc.public_key().as_bytes(), 2);
        let fake_payload = SyncPayload::sign(fake_card, vec![], &attacker_sk);
        assert_eq!(
            process_incoming_sync(&pool, &my_onion, &fake_payload, None).await,
            Err("pinned signing key mismatch (possible impersonation)")
        );

        // Alice's pinned keys are untouched
        let peer: Peer = sqlx::query_as("SELECT * FROM peers WHERE onion_address = ?")
            .bind(&alice_onion)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(peer.signing_public_key, hex::encode(alice_sk.verifying_key().to_bytes()));
        assert_eq!(peer.public_key, hex::encode(alice_enc_1.public_key().as_bytes()));
        assert_eq!(peer.identity_seq, 1);

        // Legitimate rotation signed by Alice's pinned key with seq = 2 succeeds
        let card2 = IdentityCard::sign(&alice_onion, &alice_sk, alice_enc_2.public_key().as_bytes(), 2);
        let payload2 = SyncPayload::sign(card2, vec![], &alice_sk);
        assert!(process_incoming_sync(&pool, &my_onion, &payload2, None).await.is_ok());

        let rotated: Peer = sqlx::query_as("SELECT * FROM peers WHERE onion_address = ?")
            .bind(&alice_onion)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rotated.public_key, hex::encode(alice_enc_2.public_key().as_bytes()));
        assert_eq!(rotated.identity_seq, 2);

        // Stale seq = 1 replay is rejected
        assert_eq!(
            process_incoming_sync(&pool, &my_onion, &payload1, None).await,
            Err("stale identity card sequence")
        );
    }

    #[tokio::test]
    async fn sync_verifies_messages_preserves_is_encrypted_and_blocks_forgeries() {
        let pool = test_pool().await;
        let my_onion = format!("{HOST}.onion");
        let alice_onion = format!("{HOST_B}.onion");
        let carol_onion = format!("{HOST_C}.onion");
        let (alice_sk, alice_enc) = keypair(30);
        let (carol_sk, _) = keypair(31);

        sqlx::query("INSERT INTO peers (nickname, onion_address) VALUES (?, ?)")
            .bind("Alice")
            .bind(&alice_onion)
            .execute(&pool)
            .await
            .unwrap();

        let ts = "2026-12-19 01:02:03".to_string();
        let valid_content = "{\"ciphertext\":\"valid\"}".to_string();
        let valid_sig = sign_message_record(&alice_sk, &alice_onion, &valid_content, &ts, true, None, None);

        let valid_msg = MessageSync {
            content: valid_content,
            timestamp: ts.clone(),
            signature: valid_sig,
            file_data_base64: None,
            file_name: None,
            author_onion: alice_onion.clone(),
            is_encrypted: true,
        };

        let mut forged_msg = valid_msg.clone();
        forged_msg.content = "{\"ciphertext\":\"tampered\"}".to_string();

        let stranger_content = "{\"ciphertext\":\"stranger\"}".to_string();
        let stranger_sig = sign_message_record(&carol_sk, &carol_onion, &stranger_content, &ts, true, None, None);
        let stranger_msg = MessageSync {
            content: stranger_content,
            timestamp: ts,
            signature: stranger_sig,
            file_data_base64: None,
            file_name: None,
            author_onion: carol_onion,
            is_encrypted: true,
        };

        let card = IdentityCard::sign(&alice_onion, &alice_sk, alice_enc.public_key().as_bytes(), 1);
        let payload = SyncPayload::sign(card, vec![valid_msg, forged_msg, stranger_msg], &alice_sk);

        let stats = process_incoming_sync(&pool, &my_onion, &payload, Some(&alice_onion))
            .await
            .expect("sync should succeed");
        assert_eq!(stats, SyncStats { accepted: 1, rejected: 2 });

        // Verify stored message preserved is_encrypted = true
        let stored: Vec<(String, bool)> =
            sqlx::query_as("SELECT content, is_encrypted FROM peer_messages")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(stored, vec![("{\"ciphertext\":\"valid\"}".to_string(), true)]);

        // Carol was NOT auto-added to peers
        let peer_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM peers")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(peer_count.0, 1);
    }

    #[tokio::test]
    async fn sync_rejects_mismatched_dialed_peer_and_tampered_payload_signature() {
        let pool = test_pool().await;
        let my_onion = format!("{HOST}.onion");
        let alice_onion = format!("{HOST_B}.onion");
        let other_onion = format!("{HOST_C}.onion");
        let (alice_sk, alice_enc) = keypair(40);

        sqlx::query("INSERT INTO peers (nickname, onion_address) VALUES (?, ?)")
            .bind("Alice")
            .bind(&alice_onion)
            .execute(&pool)
            .await
            .unwrap();

        let card = IdentityCard::sign(&alice_onion, &alice_sk, alice_enc.public_key().as_bytes(), 1);
        let mut payload = SyncPayload::sign(card, vec![], &alice_sk);

        // Dialed peer mismatch rejected
        assert_eq!(
            process_incoming_sync(&pool, &my_onion, &payload, Some(&other_onion)).await,
            Err("identity card onion address does not match dialed peer")
        );

        // Tampering payload messages invalidates payload_signature
        payload.messages.push(MessageSync {
            content: "injected".to_string(),
            timestamp: "2026-12-19 00:00:00".to_string(),
            signature: "00".repeat(64),
            file_data_base64: None,
            file_name: None,
            author_onion: alice_onion.clone(),
            is_encrypted: true,
        });
        assert_eq!(
            process_incoming_sync(&pool, &my_onion, &payload, Some(&alice_onion)).await,
            Err("sync payload signature verification failed")
        );
    }
}
