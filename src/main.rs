mod bridges;
mod circles;
mod lan;
mod lantern;
mod qr;
mod tor_auth;
mod vault;

use std::{
    net::SocketAddr,
    path::Path as FsPath,
    sync::Arc,
};

use arti_client::TorClient;
use askama::Template;
use axum::{
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures::StreamExt;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sqlx::{sqlite::SqlitePoolOptions, SqlitePool};
use tokio::net::TcpListener;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::RunningOnionService;
use tor_rtcompat::PreferredRuntime;
use tower_http::services::ServeDir;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

const MAX_P2P_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

fn cover_traffic_enabled() -> bool {
    match std::env::var("HEARTH_COVER_TRAFFIC") {
        Ok(v) => !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off"),
        Err(_) => true,
    }
}

fn sync_interval_secs() -> u64 {
    std::env::var("HEARTH_SYNC_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| s.clamp(5, 300))
        .unwrap_or(30)
}

async fn init_db(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    circles::init_circle_tables(pool).await?;
    tor_auth::init_tor_auth_table(pool).await?;
    lantern::init_lantern_relay_tables(pool).await?;
    Ok(())
}

async fn security_headers(req: Request, next: Next) -> Response {
    let is_asset = req.uri().path().starts_with("/assets/");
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
    if is_asset {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=604800"),
        );
    }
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

    println!("---------------------------------------");
    println!("🔥 HEARTH — HYBRID PQ CIRCLES EDITION");
    println!("---------------------------------------");
    println!("✅ Database mounted: ./chat.db");

    let vault = Arc::new(vault::Vault::from_env().map_err(|e| anyhow::anyhow!(e))?);
    if vault.is_encrypted() {
        println!("🔒 Vault At-Rest Encryption: ACTIVE (Argon2id + ChaCha20-Poly1305 for keys & chat.db)");
    } else {
        println!("⚠️  Vault At-Rest Encryption: UNLOCKED (set HEARTH_PASSPHRASE to seal keys & chat.db)");
    }

    let signing_key = get_or_create_identity(&vault)?;

    // --- Tor Integration (with optional Bridges / Pluggable Transports) ---
    let (tor_config, bridge_count) =
        tor_auth::build_tor_client_config_from_env().map_err(|e| anyhow::anyhow!(e))?;
    if bridge_count > 0 {
        println!("🌉 Tor Bridges Configured: {} bridge(s)", bridge_count);
    }
    println!("🧅 Bootstrapping Tor (this may take a while)...");
    let tor_client = TorClient::create_bootstrapped(tor_config).await?;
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
    let onion_config =
        tor_auth::build_onion_service_config(restricted_discovery, &authorized_clients)
            .map_err(|e| anyhow::anyhow!(e))?;

    let (onion_service, mut rend_requests) = tor_client.launch_onion_service(onion_config)?;

    let onion_address = onion_service
        .onion_name()
        .map(|name| name.to_string().to_ascii_lowercase())
        .unwrap_or_else(|| "Generating...".to_string());

    let lan_enabled = lan::lan_sync_enabled();
    let cover_traffic = cover_traffic_enabled();
    let interval_secs = sync_interval_secs();

    // Bind dedicated internal P2P listener so Tor ONLY reaches /api/v1/circle/*
    // and NEVER exposes the local UI (127.0.0.1:3000). When LAN sync is opted in,
    // bind P2P on 0.0.0.0:0 for direct off-grid local syncing (still 100% PQ MLS + signed).
    let p2p_bind: SocketAddr = if lan_enabled {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([127, 0, 0, 1], 0))
    };
    let p2p_listener = TcpListener::bind(p2p_bind).await?;
    let p2p_port = p2p_listener.local_addr()?.port();
    let tor_forward_addr = SocketAddr::from(([127, 0, 0, 1], p2p_port));

    // Background task to forward incoming Tor onion streams ONLY to the P2P listener
    tokio::spawn(async move {
        while let Some(rend_request) = rend_requests.next().await {
            let forward_addr = tor_forward_addr;
            tokio::spawn(async move {
                if let Ok(mut stream_requests) = rend_request.accept().await {
                    while let Some(stream_request) = stream_requests.next().await {
                        let forward_addr = forward_addr;
                        tokio::spawn(async move {
                            if let Ok(mut tor_stream) =
                                stream_request.accept(Connected::new_empty()).await
                            {
                                if let Ok(mut local_stream) =
                                    tokio::net::TcpStream::connect(forward_addr).await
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

    // --- Initialize Hybrid Post-Quantum OpenMLS Circle Engine ---
    let circle_engine = circles::CircleEngine::new(
        onion_address.clone(),
        signing_key.clone(),
        Some(circles::default_mls_store_path()),
        Some(vault.clone()),
    )
    .map_err(|e| anyhow::anyhow!("Failed to initialize Circle MLS engine: {e}"))?;

    let my_peer_id = circle_engine.peer_id().to_string();
    let lan_cache = Arc::new(tokio::sync::Mutex::new(lan::LanPeerCache::default()));

    if lan_enabled {
        let sender_tag = lan::derive_lan_sender_tag(&my_peer_id);
        match lan::spawn_lan_listener(sender_tag, lan_cache.clone()).await {
            Ok(()) => println!("📡 LAN Off-Grid Sync: ENABLED (blinded MLS tags on port {})", p2p_port),
            Err(e) => println!("⚠️  LAN Sync listener unavailable: {}", e),
        }
    }

    println!("---------------------------------------");
    println!("🧅 Onion Service: {}", onion_address);
    println!("🆔 Peer ID: {}", my_peer_id);
    println!("🛡️  MLS Ciphersuite: {:?}", circles::CIRCLE_CIPHERSUITE);
    println!(
        "🛡️  Tor v3 Restricted Discovery: {}",
        if restricted_discovery { "ENABLED (dark mode)" } else { "OPEN" }
    );
    println!(
        "⏱️  Pure Batched Sync: every {}s · Cover Traffic: {}",
        interval_secs,
        if cover_traffic { "ON" } else { "OFF" }
    );
    println!("---------------------------------------");

    let app_state = Arc::new(AppState {
        pool,
        onion_address: onion_address.clone(),
        tor_client: tor_client.clone(),
        onion_service,
        restricted_discovery,
        vault_encrypted: vault.is_encrypted(),
        lan_enabled,
        cover_traffic,
        circle_engine: Arc::new(tokio::sync::Mutex::new(circle_engine)),
    });

    // --- Pure Batched Fixed-Interval Circle Sync Worker (+ Cover Traffic, Lanterns, LAN) ---
    let sync_state = app_state.clone();
    let sync_lan_cache = lan_cache.clone();
    let sync_sender_tag = lan::derive_lan_sender_tag(&my_peer_id);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        loop {
            interval.tick().await;
            let all_circles = circles::CircleEngine::list_circles(&sync_state.pool)
                .await
                .unwrap_or_default();

            let mut blinded_tags_for_lan = Vec::new();

            for circle in all_circles {
                let members =
                    circles::CircleEngine::list_members(&sync_state.pool, &circle.circle_id)
                        .await
                        .unwrap_or_default();
                let local_envelopes =
                    circles::CircleEngine::list_envelopes(&sync_state.pool, &circle.circle_id)
                        .await
                        .unwrap_or_default();
                let known_ids: Vec<String> = local_envelopes
                    .iter()
                    .map(|e| e.envelope_id.clone())
                    .collect();

                let (sync_req, lantern_creds) = {
                    let engine = sync_state.circle_engine.lock().await;
                    let req = engine.sign_batch_sync_request(
                        &circle.circle_id,
                        known_ids.clone(),
                        local_envelopes.clone(),
                        sync_state.cover_traffic,
                    );
                    let creds = engine.export_lantern_credentials(&circle.circle_id).ok();
                    (req, creds)
                };

                if let Some((ref tag, _)) = lantern_creds {
                    blinded_tags_for_lan.push(tag.clone());
                }

                // 1. Batched member-to-member sync over Tor (with fixed-bucket cover padding when idle)
                for member in members {
                    if member.status != "active"
                        || member.onion_address == sync_state.onion_address
                    {
                        continue;
                    }
                    let state = sync_state.clone();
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
                        lantern::list_circle_lanterns(&sync_state.pool, &circle.circle_id)
                            .await
                            .unwrap_or_default();
                    for l in attached_lanterns {
                        let state = sync_state.clone();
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

                    // 3. Direct off-grid LAN sync with local peers advertising the same blinded tag
                    if sync_state.lan_enabled {
                        let lan_targets = {
                            let mut cache = sync_lan_cache.lock().await;
                            cache.peers_for_tag(&circle_tag)
                        };
                        for target_addr in lan_targets {
                            let state = sync_state.clone();
                            let req = sync_req.clone();
                            tokio::spawn(async move {
                                if let Ok(resp) =
                                    lan::lan_post_json::<_, circles::CircleBatchSyncResponse>(
                                        target_addr,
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
                    }
                }
            }

            if sync_state.lan_enabled && !blinded_tags_for_lan.is_empty() {
                let _ = lan::broadcast_lan_beacon(&lan::LanBeacon {
                    version: 1,
                    sender_tag: sync_sender_tag.clone(),
                    p2p_port,
                    blinded_circle_tags: blinded_tags_for_lan,
                })
                .await;
            }
        }
    });

    // Local-only Web UI Router (127.0.0.1:3000) — NEVER exposed to Tor or LAN
    let ui_app = Router::new()
        .route("/", get(index))
        .route("/circles", get(list_circles_handler).post(create_circle_handler))
        .route("/circles/join", post(join_circle_handler))
        .route("/circles/:id/invite", post(create_circle_invite_handler))
        .route(
            "/circles/:id/messages",
            get(list_circle_messages_handler).post(send_circle_message_handler),
        )
        .route("/circles/:id/remove", post(remove_circle_member_handler))
        .route(
            "/circles/:id/members/:peer_id/safety-number",
            get(member_safety_number_handler),
        )
        .route(
            "/circles/:id/members/:peer_id/verify",
            post(verify_circle_member_handler),
        )
        .route(
            "/circles/:id/lanterns",
            get(list_circle_lanterns_handler).post(attach_circle_lantern_handler),
        )
        .route("/circles/:id/bridge-share", post(bridge_share_handler))
        .route("/bridges/introduction", post(create_vouched_intro_handler))
        .route(
            "/bridges/verify-introduction",
            post(verify_vouched_intro_handler),
        )
        .nest_service("/assets", ServeDir::new("assets").precompressed_gzip())
        .layer(middleware::from_fn(security_headers))
        .with_state(app_state.clone());

    // Isolated P2P Protocol Router (Tor-facing / optional LAN-facing ONLY)
    let p2p_app = Router::new()
        .route("/api/v1/circle/join", post(p2p_circle_join))
        .route("/api/v1/circle/envelope", post(p2p_circle_envelope))
        .route("/api/v1/circle/sync", post(p2p_circle_sync))
        .layer(DefaultBodyLimit::max(MAX_P2P_BODY_BYTES))
        .with_state(app_state);

    let ui_addr = SocketAddr::from(([127, 0, 0, 1], 3000));
    println!("✅ UI Live at: http://{} (local only)", ui_addr);
    println!(
        "✅ P2P Protocol bound on port {} (/api/v1/circle/* only)",
        p2p_port
    );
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
    lan_enabled: bool,
    cover_traffic: bool,
    circle_engine: Arc<tokio::sync::Mutex<circles::CircleEngine>>,
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    onion_address: String,
    peer_id_short: String,
    vault_encrypted: bool,
    restricted_discovery: bool,
    lan_enabled: bool,
    cover_traffic: bool,
    ciphersuite: String,
}

async fn index(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let peer_id_short = {
        let engine = state.circle_engine.lock().await;
        engine.peer_id().chars().take(12).collect::<String>()
    };

    IndexTemplate {
        onion_address: state.onion_address.clone(),
        peer_id_short,
        vault_encrypted: state.vault_encrypted,
        restricted_discovery: state.restricted_discovery,
        lan_enabled: state.lan_enabled,
        cover_traffic: state.cover_traffic,
        ciphersuite: "ML-KEM-768+X25519 · ChaCha20 · ML-DSA-44".to_string(),
    }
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

#[cfg(test)]
pub(crate) fn normalize_onion_address(addr: &str) -> Option<String> {
    let normalized = addr.trim().to_ascii_lowercase();
    is_valid_onion_address(&normalized).then_some(normalized)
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

// --- Multi-Circle, Lantern, Bridge & QR HTTP Handlers ---

#[derive(Serialize)]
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

#[derive(Serialize)]
struct CreateInviteOutput {
    invite_uri: String,
    qr_svg_data_uri: String,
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

#[derive(Serialize)]
struct SafetyNumberOutput {
    safety_number: String,
    qr_svg_data_uri: String,
    verified: bool,
}

#[derive(Deserialize)]
struct VerifyMemberInput {
    verified: bool,
}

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

#[derive(Serialize)]
struct CreateIntroOutput {
    intro_uri: String,
    qr_svg_data_uri: String,
    expires_at: i64,
    vouched_by: String,
}

#[derive(Deserialize)]
struct VerifyIntroInput {
    intro_uri: String,
}

async fn tor_post_json<Req: Serialize, Resp: serde::de::DeserializeOwned>(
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
    stream
        .flush()
        .await
        .map_err(|e| format!("Tor flush failed: {e}"))?;

    // Stop at Content-Length instead of waiting for EOF: Arti peers close streams with
    // END reason MISC, which surfaces as a read error even after a complete response.
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let total_len = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..pos]);
            let len = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .ok_or("peer response has no valid Content-Length")?;
            break (pos + 4)
                .checked_add(len)
                .ok_or("peer response Content-Length too large")?;
        }
        if raw.len() > 64 * 1024 {
            return Err("peer response headers too large".into());
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("Tor read failed: {e}"))?;
        if n == 0 {
            return Err("peer closed before sending a response".into());
        }
        raw.extend_from_slice(&chunk[..n]);
    };
    while raw.len() < total_len {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("Tor read failed: {e}"))?;
        if n == 0 {
            return Err("peer closed mid-response".into());
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    raw.truncate(total_len);
    let response = String::from_utf8(raw).map_err(|e| format!("non-UTF-8 response: {e}"))?;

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

    let qr_svg_data_uri =
        qr::render_qr_svg_data_uri(&invite_uri).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(CreateInviteOutput {
        invite_uri,
        qr_svg_data_uri,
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

/// Pure batched send: encrypts and stores the padded hybrid PQ MLS envelope locally.
/// Delivery happens exclusively on the steady batched sync cadence (preventing AI timing correlation).
async fn send_circle_message_handler(
    State(state): State<Arc<AppState>>,
    Path(circle_id): Path<String>,
    Json(input): Json<SendCircleMessageInput>,
) -> Result<Json<circles::CircleMessageRecord>, (StatusCode, String)> {
    let (_, record) = {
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
    Ok(Json(record))
}

async fn remove_circle_member_handler(
    State(state): State<Arc<AppState>>,
    Path(circle_id): Path<String>,
    Json(input): Json<RemoveCircleMemberInput>,
) -> Result<StatusCode, (StatusCode, String)> {
    {
        let mut engine = state.circle_engine.lock().await;
        engine
            .remove_member(&state.pool, &circle_id, &input.peer_id)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    }

    let _ = tor_auth::revoke_peer_clients(&state.pool, &input.peer_id).await;
    let _ = tor_auth::reload_onion_service_auth(
        &state.pool,
        &state.onion_service,
        state.restricted_discovery,
    )
    .await;

    Ok(StatusCode::OK)
}

async fn member_safety_number_handler(
    State(state): State<Arc<AppState>>,
    Path((circle_id, peer_id)): Path<(String, String)>,
) -> Result<Json<SafetyNumberOutput>, (StatusCode, String)> {
    let engine = state.circle_engine.lock().await;
    let (safety_number, qr_svg_data_uri, verified) = engine
        .member_safety_number(&state.pool, &circle_id, &peer_id)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(SafetyNumberOutput {
        safety_number,
        qr_svg_data_uri,
        verified,
    }))
}

async fn verify_circle_member_handler(
    State(state): State<Arc<AppState>>,
    Path((circle_id, peer_id)): Path<(String, String)>,
    Json(input): Json<VerifyMemberInput>,
) -> Result<StatusCode, (StatusCode, String)> {
    circles::CircleEngine::set_member_verified(&state.pool, &circle_id, &peer_id, input.verified)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(StatusCode::OK)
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
    let (_, record, _) = {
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
    let qr_svg_data_uri =
        qr::render_qr_svg_data_uri(&intro_uri).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(CreateIntroOutput {
        intro_uri,
        qr_svg_data_uri,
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

// --- Tor / LAN P2P Protocol Handlers (/api/v1/circle/*) ---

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

    let invite_id = circles::derive_invite_id(&req.invite_secret);
    let slug = tor_auth::invite_auth_slug(&invite_id);
    let _ = tor_auth::bind_client_peer(&state.pool, &slug, &req.invitee_peer_id).await;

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

    let (tor_config, bridge_count) =
        tor_auth::build_tor_client_config_from_env().map_err(|e| anyhow::anyhow!(e))?;
    if bridge_count > 0 {
        println!("🌉 Tor Bridges Configured: {} bridge(s)", bridge_count);
    }
    println!("🧅 Bootstrapping Tor...");

    let tor_client = TorClient::create_bootstrapped(tor_config).await?;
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
        .layer(DefaultBodyLimit::max(MAX_P2P_BODY_BYTES))
        .with_state(pool);

    axum::serve(p2p_listener, lantern_app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd";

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
        assert!(!is_valid_onion_address(&format!("{}.onion", &HOST[..16])));
        assert!(!is_valid_onion_address(&format!("{HOST}a.onion")));
        assert!(!is_valid_onion_address(&format!("{HOST}.com")));
    }

    #[test]
    fn rejects_non_base32_characters() {
        for bad in ['0', '1', '8', '9', '!', ' ', '/', '.', '-'] {
            let mut host: String = HOST[..55].to_string();
            host.push(bad);
            assert!(
                !is_valid_onion_address(&format!("{host}.onion")),
                "accepted {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn batched_cover_sync_signs_and_verifies_idle_cover_padding() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        init_db(&pool).await.unwrap();

        let mut alice = circles::CircleEngine::new(
            format!("{HOST}.onion"),
            SigningKey::from_bytes(&[5; 32]),
            None,
            None,
        )
        .unwrap();
        let circle = alice.create_circle(&pool, "CoverTest", "Alice").await.unwrap();

        // Idle sync tick with cover_traffic = true attaches random 1 KiB-bucket padding
        let cover_req = alice.sign_batch_sync_request(&circle.circle_id, vec![], vec![], true);
        assert!(cover_req.cover_padding.as_ref().is_some_and(|p| p.len() >= 1024));

        // Server verifies signature over cover_padding and accepts it cleanly
        let resp = alice.handle_batch_sync(&pool, &cover_req).await.unwrap();
        assert_eq!(resp.circle_id, circle.circle_id);

        // Tampering cover_padding invalidates the Ed25519 signature
        let mut tampered = cover_req.clone();
        tampered.cover_padding = Some("AAAA".to_string());
        assert!(alice.handle_batch_sync(&pool, &tampered).await.is_err());
    }
}
