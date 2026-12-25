# FEATURE_MAP — hearth

> Written from the source at commit `1a69ed1`. Where `README.md` and the code disagree, this file follows the code and says so.
> Updated 2026-12-25 for the typed message payload, the approved media design, the asset build script, attachment storage, the upload route, attachment transfer, and attachment playback and controls.
> No build or test was run while writing the original; commands come from `Cargo.toml` and `README.md`.

## 1. Overview & Architecture

Hearth is a single Rust binary (axum + SQLite + embedded Arti Tor) for small, invite-only encrypted groups called **Circles**. Group encryption is OpenMLS with a hybrid post-quantum ciphersuite; each node publishes a Tor v3 onion service and serves a vanilla-JS web UI on localhost only. Sending a message only stores it locally: a background worker delivers it on a fixed interval over Tor, optional Lantern relays, and optional LAN. The same binary can instead run as a headless **Lantern** store-and-forward relay.

```text
Browser ──► UI router 127.0.0.1:3000 ──► CircleEngine (Mutex) ──► chat.db (SQLite)
            (/, /circles/*, /bridges/*)        │                  mls_store.json, identity.key (Vault)
                                               ▼
                              sync worker, every 30 s by default
                               │ Tor: members │ Tor: Lanterns │ LAN: TCP peers (opt-in)
                               ▼              ▼               ▼
Remote node: onion service ──► P2P router (ephemeral port) /api/v1/circle/{join,envelope,sync,attachment/*}
Lantern:     onion service ──► relay router               /api/v1/lantern/{push,pull} ──► lantern.db
```

## 2. Feature Map

Names in the Verification column are Rust tests, all run by `cargo test`. "Manual" means no automated test covers it.

| Feature | Entry Point (Route / CLI / Contract / UI) | Key Files & Symbols | State / Data / External Deps | Verification |
| :--- | :--- | :--- | :--- | :--- |
| Node startup and router isolation | `cargo run`; UI on `127.0.0.1:3000`, P2P on an ephemeral port | `src/main.rs`: `main`, `init_db`, `AppState`, `security_headers`, `shutdown_signal` | `chat.db`; Tor network via `arti-client` | Manual (needs Tor) |
| Create / list Circles | `GET`, `POST /circles`; "Create Circle" form | `src/circles.rs`: `CircleEngine::create_circle`, `list_circles`, `list_members`, `CIRCLE_CIPHERSUITE` | Tables `circles`, `circle_members`; OpenMLS | `member_vouch_join_epoch_forward_secrecy_and_eviction` |
| MemberVouch invites (single-use, signed, expiring) | `POST /circles/:id/invite`; "Issue Vouch Invite" | `src/circles.rs`: `CircleInvite`, `create_invite`, `derive_invite_id`; `src/main.rs`: `create_circle_invite_handler` | Table `circle_invites` (hashed secret); 24 h default TTL; `hearth://circle-invite/v1/` URI | `multi_circle_isolation_and_invite_tampering_rejected` |
| Join a Circle | `POST /circles/join` → remote `POST /api/v1/circle/join` | `src/circles.rs`: `build_join_request`, `accept_join_request`, `complete_join`; `src/main.rs`: `join_circle_handler`, `p2p_circle_join` | MLS KeyPackage / Welcome; Tor | `member_vouch_join_epoch_forward_secrecy_and_eviction`, `rejoining_a_circle_keeps_history_and_verified_members`, `rejoining_clears_verified_when_a_members_key_changed` (engine only, no Tor) |
| Encrypted messaging | `GET`, `POST /circles/:id/messages`; chat form | `src/circles.rs`: `send_message`, `process_envelope`, `list_messages`, `pad_to_bucket`, `compute_envelope_id` | Tables `circle_envelopes`, `circle_messages` | `padding_buckets_roundtrip_and_hide_exact_length`, `multi_circle_isolation_and_invite_tampering_rejected`, `list_messages_returns_the_newest_messages_in_ascending_order` |
| Typed message payload (used by attachments) | None; optional `payload` inside the encrypted message | `src/circles.rs`: `InnerPayload`, `CircleInnerMessage::decode`, `send_message_with_payload` | Not sent to the UI. Not stored, except attachment manifests | `typed_payload_round_trips_between_two_engines`, `unknown_payload_type_falls_back_to_content_and_is_stored`, `malformed_payload_falls_back_to_content_and_is_stored`, `old_format_message_without_payload_is_stored`, `plain_text_inner_message_encoding_is_unchanged_by_payload_field` |
| Attachment upload | "Attach" button and panel; `POST /circles/:id/attachments`, multipart: `author_name`, `caption`, `mime`, then `file` last; needs `X-Hearth-Request: 1` | `src/upload.rs`: `router`, `UploadState`, `check_local_ui_request`, `upload_attachment`, `receive_upload`; `assets/app.js`: `openAttachPanel`, `reencodeImage`, `uploadFile` | Body limit 100 MiB + 64 KiB; 507 at the Circle cap | Tests in `src/upload.rs`; live `curl` (TODO.md Run log) |
| Attachments: storage, manifest, and sending | Sending: the upload route above. Receiving: `process_envelope` stores manifests | `src/attachments.rs`: `AttachmentManifest`, `store_upload`, `link_upload`, `store_received_manifest`, `reserve_download`, `store_received_chunk`, `finish_download`, `read_plain_chunk`, `verify_file`, `circle_usage`, `delete_attachment_data`; `src/circles.rs`: `send_attachment` | Tables `circle_attachments`, `circle_attachment_chunks`; 100 MiB per file, 1 GiB per Circle | Tests in `src/attachments.rs`; `attachment_manifest_is_stored_by_sender_and_receiver`, `invalid_attachment_manifest_stores_the_message_but_no_attachment`, `attachment_claiming_another_author_is_rejected`, `attachment_that_cannot_be_sent_leaves_no_rows`, `attachments_are_sealed_at_rest_and_survive_reopening_the_database` |
| Attachment transfer between members | `POST /api/v1/circle/attachment/{wants,pull,push}` (P2P); background worker; `POST /circles/:id/attachments/:manifest_envelope_id/download` queues or resumes a download | `src/transfer.rs`: `Transfers`, `spawn_worker`, `run_round`, `exchange`, `handle_wants`, `handle_pull`, `handle_push`, `SignedMessage`; `src/peer_http.rs`: `PeerTransport`, `NetTransport`, `post_capped`; `src/attachments.rs`: `open_wants`, `record_relay_want`, `admit_relay`, `expire_relays`; `src/circles.rs`: `current_members`; `src/upload.rs`: `download_attachment` | Table `circle_attachment_relay_wants`; `HEARTH_ATTACHMENT_RELAY`; 256 MiB relay cap per node, 24 h | Tests in `src/transfer/tests.rs` and `src/peer_http.rs`; `download_route_queues_once_and_has_the_same_guard`. Two real nodes: 3 MB over Tor (TODO.md Run log) |
| Attachment playback | `GET`, `HEAD /circles/:id/attachments/:manifest_envelope_id/content`, with `Range`; `?download=1` to save | `src/media.rs`: `attachment_content`, `stream_range`, `parse_range`, `sniff_media_type`, `content_disposition`; `assets/app.js`: `showAttachmentMedia` | Reads one chunk at a time; type from the file's first bytes; 409 until ready | Tests in `src/media.rs`; live `curl` and headless Chrome (TODO.md Run log) |
| Attachment list, pause, and delete | `GET /circles/:id/attachments`; `POST …/:manifest_envelope_id/pause`; `DELETE …/:manifest_envelope_id`; cards in the feed | `src/upload.rs`: `list_attachments`, `pause_attachment`, `delete_attachment`; `src/attachments.rs`: `list_attachments`, `pause_download`, `delete_attachment_data`; `assets/app.js`: `syncAttachmentCard`, `attachmentAction` | Delete is local, overwrites the chunks, and keeps the manifest | `list_reports_every_state_and_progress`, `pause_and_resume_a_download`, `delete_removes_the_chunks_and_allows_another_download`, `deleting_overwrites_the_chunks_in_the_database_file`, `every_state_changing_route_has_the_guard`, `p2p_router_has_no_ui_attachment_routes`; UI: manual |
| Batched sync and cover padding | Background worker → `POST /api/v1/circle/sync` | `src/main.rs`: worker in `main`, `tor_post_json`, `p2p_circle_sync`; `src/peer_http.rs`: `post_json`; `src/circles.rs`: `sign_batch_sync_request`, `handle_batch_sync` | `HEARTH_SYNC_INTERVAL_SECS`, `HEARTH_COVER_TRAFFIC` | `batched_cover_sync_signs_and_verifies_idle_cover_padding` |
| Direct envelope ingest | `POST /api/v1/circle/envelope` (P2P) | `src/main.rs`: `p2p_circle_envelope` | Served, but nothing in this repo calls it | Manual |
| Member eviction | `POST /circles/:id/remove`; "Evict" button | `src/circles.rs`: `remove_member`; `src/tor_auth.rs`: `revoke_peer_clients` | New MLS epoch; `circle_members.status` | `member_vouch_join_epoch_forward_secrecy_and_eviction`, `authorize_bind_and_revoke_persists_in_sqlite` |
| Safety Numbers and verified flag | `GET /circles/:id/members/:peer_id/safety-number`, `POST /circles/:id/members/:peer_id/verify` | `src/qr.rs`: `compute_safety_number`, `safety_number_with_qr`; `src/circles.rs`: `member_safety_number`, `set_member_verified` | `circle_members.verified` (local only) | `safety_number_is_symmetric_and_detects_key_substitution` |
| QR codes (invites, intros, safety numbers) | Returned as `qr_svg_data_uri` in JSON | `src/qr.rs`: `render_qr_svg_data_uri` | `qrcode` crate; needs CSP `img-src data:` | `renders_valid_svg_data_uri_qr_code` |
| Bridge: Vouched Introduction | `POST /bridges/introduction`, `POST /bridges/verify-introduction` | `src/bridges.rs`: `VouchedIntroduction`; `src/circles.rs`: `create_vouched_introduction` | `hearth://bridge-intro/v1/` URI; 7-day default TTL. Verifies a vouch; does not admit anyone | `vouched_introduction_uri_roundtrip_and_tamper_detection` |
| Bridge: consent-gated share | `POST /circles/:id/bridge-share`; "Bridgeable" checkbox, "Bridge →" select | `src/bridges.rs`: `BridgeShareAttestation`; `src/circles.rs`: `bridge_share_message` | Requires `circle_messages.shareable` | `bridge_share_enforces_author_shareable_consent` |
| Lantern relay daemon | `cargo run -- --mode lantern` or `HEARTH_MODE=lantern`; `POST /api/v1/lantern/push`, `/pull` | `src/main.rs`: `run_lantern_relay`; `src/lantern.rs`: `is_lantern_mode`, `handle_lantern_push`, `handle_lantern_pull`, `prune_expired` | `lantern.db`: `lantern_mailboxes`, `lantern_store`; 14-day TTL, 200 envelopes / 16 MiB per tag | `zero_knowledge_lantern_relays_offline_pq_messages_and_blocks_unauthorized_tokens` |
| Attach Lantern to a Circle | `GET`, `POST /circles/:id/lanterns`; "Lanterns" panel | `src/lantern.rs`: `attach_lantern_to_circle`, `list_circle_lanterns`; `src/circles.rs`: `export_lantern_credentials` | Table `lanterns`. No detach route | Credentials: same Lantern test. Attach/list: manual |
| Tor Restricted Discovery ("dark" mode) | On by default; `HEARTH_RESTRICTED_DISCOVERY` | `src/tor_auth.rs`: `build_onion_service_config`, `authorize_client`, `reload_onion_service_auth`, `install_client_discovery_secret` | Table `tor_authorized_clients`; Arti keystore | `generates_valid_descriptor_x25519_and_builds_restricted_config`, `authorize_bind_and_revoke_persists_in_sqlite` |
| Tor bridges / pluggable transports | `HEARTH_TOR_BRIDGES`, `HEARTH_TOR_PT_OBFS4`, `HEARTH_TOR_PT_SNOWFLAKE` | `src/tor_auth.rs`: `build_tor_client_config_from_env`, `build_tor_client_config` | External `obfs4` / `snowflake` client binaries | `tor_client_config_parses_obfs4_bridge_lines` |
| LAN off-grid sync (opt-in) | `HEARTH_LAN_SYNC=1`; UDP multicast `239.255.77.77:5354` | `src/lan.rs`: `LanBeacon`, `LanPeerCache`, `spawn_lan_listener`, `broadcast_lan_beacon`, `lan_post_json` | In-memory peer cache, 90 s TTL | `lan_beacon_records_only_other_peers_matching_blinded_tags` (cache only) |
| At-rest vault | `HEARTH_PASSPHRASE` | `src/vault.rs`: `Vault`, `seal_bytes`, `open_bytes`, `seal_db_text`, `open_db_text`, `seal_db_bytes`, `open_db_bytes`; `src/main.rs`: `get_or_create_identity` | `identity.key`, `mls_store.json`, `vault.salt`, `circle_messages.content`, `circle_attachments.meta_sealed`, `circle_attachment_chunks.data` | `seal_open_roundtrip_and_wrong_passphrase_rejected`, `db_text_encryption_binds_envelope_aad_and_fails_closed`, `db_blob_encryption_round_trips_and_fails_closed`, `db_blobs_are_stored_as_is_without_a_passphrase`, `circle_messages_are_encrypted_at_rest_in_sqlite_when_vault_enabled` |
| Web UI | `GET /`, `/assets/*` | `templates/index.html`, `src/main.rs`: `IndexTemplate`; `assets/app.js`: `refreshCircles`, `selectCircle`, `renderMessages`, `updateMessageRow`, `syncBridgeSelect` | Polls messages every 2.5 s, Circles every 5 s; updates feed rows in place; `localStorage` keys `hearth_display_name`, `hearth_theme_mode`, `hearth_glitch_mode` | Manual |
| Animated flyover background | `#hearth-flyover` canvas; `MODE` and `GLITCH` buttons | `assets/flyover_gl.js` (WebGL2), `assets/flyover.js` (Canvas 2D fallback) | `assets/sprites/`; `hearth-theme-change` event; `prefers-reduced-motion` | Manual |

## 3. Repository Layout

```text
.
├── Cargo.toml / Cargo.lock     # Single crate `hearth`, edition 2021; no custom features or bins
├── README.md                   # User guide, env var table, endpoint list
├── src/
│   ├── main.rs                 # Startup, routers, HTTP handlers, sync worker, Lantern daemon, shared hex/onion helpers
│   ├── circles.rs              # Core: schema, MLS engine, invites, join, envelopes, messages, sync
│   ├── attachments.rs          # Attachment manifest, chunk encryption, storage, and limits
│   ├── transfer.rs             # Attachment transfer: P2P endpoints and worker; tests in transfer/tests.rs
│   ├── peer_http.rs            # Size-capped HTTP requests to other nodes over Tor or LAN
│   ├── upload.rs               # Attachment routes for the UI router (upload, list, download, pause, delete), with their request guard
│   ├── media.rs                # Serves attachment content: Range, content type, headers
│   ├── lantern.rs              # Relay storage and auth, plus client-side Lantern records
│   ├── bridges.rs              # Signed introductions and share attestations
│   ├── lan.rs                  # Multicast discovery and LAN HTTP client
│   ├── tor_auth.rs             # Onion client authorization and Tor bridge config
│   ├── vault.rs                # Argon2id + ChaCha20-Poly1305 at-rest encryption
│   ├── qr.rs                   # QR SVGs and Safety Numbers
│   └── db.rs                   # NOT COMPILED: no `mod db` in main.rs
├── docs/design/
│   └── media-sharing.md        # Approved design for file and media sharing; §3–§6 and §8–§13 are implemented
├── scripts/
│   └── build-assets.sh         # Regenerates assets/*.min.* and *.gz (pinned esbuild + gzip)
├── migrations/
│   └── 20240101000000_initial_schema.sql   # Legacy schema, referenced only by db.rs
├── templates/
│   └── index.html              # Askama template, compiled into the binary
└── assets/                     # Served from disk at runtime
    ├── app.js, flyover.js, flyover_gl.js, style.css    # Editable sources
    ├── *.min.js, style.min.css                         # Committed minified copies (what the page loads)
    ├── *.gz                                            # Committed gzip copies (served to gzip clients)
    └── sprites/                # hearth_atlas.webp, hearth_ground.webp
```

Created at runtime in the working directory, not in git: `chat.db`, `lantern.db`, `identity.key`, `mls_store.json`, `vault.salt`.

## 4. Build, Test & Verification Commands

`README.md` documents these three commands. The repo has no CI workflows, `package.json`, Makefile, or lint/format config.

```bash
# Unit + in-memory SQLite tests (99 test functions across 13 modules). No live Tor or browser coverage.
cargo test

# Build and run a full node. Needs network for Tor bootstrap; then open http://127.0.0.1:3000
cargo run

# Build and run the headless Lantern relay. Also needs Tor; prints its .onion address
cargo run -- --mode lantern
```

- Append a test name to run one, e.g. `cargo test bridge_share_enforces_author_shareable_consent`.
- `README.md` states Rust 1.91+; neither `Cargo.toml` nor a toolchain file enforces it.
- After editing `assets/*.js` or `assets/style.css`, run `scripts/build-assets.sh`. It minifies with `npx --yes esbuild@0.28.2` and compresses with `gzip -9 -n`. It needs node/npm and GNU gzip, plus network the first time. The output is reproducible; other gzip implementations may give different `.gz` bytes with the same content.

**Environment variables** (all optional): `HEARTH_PASSPHRASE`, `HEARTH_RESTRICTED_DISCOVERY`, `HEARTH_COVER_TRAFFIC`, `HEARTH_SYNC_INTERVAL_SECS` (clamped to 5–300), `HEARTH_LAN_SYNC`, `HEARTH_ATTACHMENT_RELAY`, `HEARTH_TOR_BRIDGES`, `HEARTH_TOR_PT_OBFS4`, `HEARTH_TOR_PT_SNOWFLAKE`, `HEARTH_MODE`, `RUST_LOG`.

## 5. Known Gotchas & Invariants

**Editing and running**

- **Editing `assets/app.js` alone changes nothing in the browser.** `templates/index.html` loads the `.min` files, and `ServeDir::precompressed_gzip` prefers their `.gz` copies. Run `scripts/build-assets.sh` after every source edit and commit all the generated files.
- Assets are sent with a 7-day `Cache-Control` and unversioned URLs, so hard-refresh after changes.
- Run from the repo root: `assets/`, the databases, and key files all use paths relative to the working directory. Template edits need a rebuild; asset edits do not.
- UI port 3000 is hardcoded, so two full nodes cannot run on one host without a code change.
- **Schema changes belong in the `init_*_tables` functions** in `src/circles.rs`, `src/tor_auth.rs`, and `src/lantern.rs`. `src/db.rs` and `migrations/` are dead code.
- **`renderMessages` keeps feed rows between refreshes**, matched by `data-envelope-id`. Never clear the feed or re-create or move an existing row there: that would restart media and lose selections. Put per-message changes in `updateMessageRow`, and write only when a value differs. `selectCircle` clears the rows when the Circle changes.
- CSP is `script-src 'self'`: no inline scripts or CDNs. Render user content with `textContent`, as `assets/app.js` does.

**Security invariants**

- Never add UI routes to the P2P router. Tor streams are forwarded only to the P2P port, and the UI has no authentication of its own.
- `HEARTH_LAN_SYNC=1` binds the P2P listener to `0.0.0.0`, exposing all `/api/v1/circle/*` routes on the local network.
- `canonical_bytes()` layouts, `*_DOMAIN` strings, and `compute_envelope_id` are wire formats. Changing them breaks signatures and IDs between versions.
- `process_envelope` must keep checking the envelope hash and that the inner `author_peer_id` matches the MLS sender.
- Decode inner messages with `CircleInnerMessage::decode`, never directly with `serde_json`: the derived `Deserialize` ignores `payload`, and `decode` ensures a bad payload cannot drop a message. MLS decrypts each envelope only once, so a feature must store its payload on receipt.
- An attachment's `file_key` is in `CircleMessageRecord.payload`, `PendingUpload`, and `StoredAttachment`. Never log a payload or send one to the UI.
- The attachment chunk format (nonce, `hearth-attachment-chunk-v1` associated data, chunk sizes, zero padding) and the `attachment/v1` manifest are wire formats. The nonce is the chunk index, so never encrypt two files or two versions of a chunk with one key.
- The attachment transfer messages, their `*_SIG_DOMAIN` strings, the bitmap, and the frame in `src/transfer.rs` are wire formats. Every field except the signature must be in `canonical_bytes`.
- **Authorize attachment requests with `current_members`, not `circle_members`**, which misses changes made by other members (M2). Answer every authorization failure with the same empty 403.
- Never hold the `circle_engine` lock during a peer request. The test network fails if a caller does.
- Store received chunks only through `store_received_chunk`, which checks the manifest hash and that a download is open. A relay entry needs `admit_relay` first.
- Do not send a relay want to a neighbour who is the only one asking for the file (`WANTED_FROM_SQL`). Otherwise one click copies the file to every member.
- Always `flush()` a Tor stream after writing: arti holds back the last partial cell.
- Look attachments up by `(circle_id, manifest_envelope_id)`. `attachment_id` is chosen by the sender and may repeat. Serve files by their content, never by the sender's `mime`.
- `security_headers` adds the page's CSP only if a handler has not set one. Only the attachment content route does (`default-src 'none'; sandbox`); do not set a weaker one elsewhere.
- Show a file inline only if `sniff_media_type` knows it. Never add a type that can run script, such as SVG, HTML, or PDF.
- **An attachment card's media element is created once and its `src` set once** (`showAttachmentMedia`). Do not touch either on a refresh, or playback restarts.
- `upload::router` checks `X-Hearth-Request`, `Host`, and `Origin`, because a browser lets any website post a multipart form. New attachment routes that change state need the same guard. The other UI routes do not have it (M11).
- Do not drop a `store_upload` future midway: its rows would stay until the next start. The upload route runs it in its own task for this reason.
- Do not hold the `circle_engine` lock during `store_upload`; only `send_attachment` needs the engine.
- Never use `INSERT OR REPLACE` on `circles`: it deletes the row first, and `ON DELETE CASCADE` wipes the Circle's history. Use `ON CONFLICT ... DO UPDATE`.
- Call `HearthMlsProvider::persist` after any MLS state change; group state lives in memory until then.
- **Keep `vault.salt` with `chat.db`.** If it is missing, a new salt is generated and existing sealed messages can no longer be decrypted. Key files embed their own salt.
- Only message content, attachment manifests and chunks, and key files are sealed. Attachment sizes, authors, and transfer states, Circle names, member names, onion addresses, and Lantern records stay plaintext in `chat.db`. Without `HEARTH_PASSPHRASE`, everything is plaintext; attachment chunks stay encrypted, but their key is stored next to them.
- `Vault::write_secret_file` stages to `identity.tmp` / `mls_store.tmp`, which `.gitignore` does not cover. Do not commit one left by a crash.
- `encryption.key` appears in `README.md` and `.gitignore`, but no current code creates it.

**Behaviour that differs from what you might expect**

- **JSON requests to peers have limits.** Join, text sync, and Lantern calls go through `peer_http::post_json`: 90 s in total and 64 MiB per response. A sync response that cannot arrive in 90 s fails on every round. In dark mode, a join right after the inviter's node starts may time out; retrying worked in testing.
- A node may hold encrypted chunks of a file its user never opened, for up to a day, because a member it can reach wants that file. Turn this off with `HEARTH_ATTACHMENT_RELAY=0`.
- Downloads start on the transfer worker's next round, not when the user clicks. A pause lets a chunk already on its way arrive.
- Deleting an attachment does not shrink `chat.db`; SQLite reuses the space.
- The attachment list shows files held for another member as `remote`, with `purpose` `relay`: the user has not downloaded them.
- LAN beacons are not authenticated. With `HEARTH_LAN_SYNC=1`, someone on the network can pose as a member's address and block transfers with that member, but cannot read or alter files.

- **Lanterns can see the real `circle_id`.** The mailbox tag is blinded, but the pushed `CircleEnvelopeWire` includes `circle_id`, `epoch`, `kind`, and `parents`, and is stored as JSON. Message content stays encrypted. This contradicts the "never learns" comments in `src/lantern.rs` and `src/circles.rs`.
- **Cover padding is only added when a Circle has no stored envelopes.** The worker passes the full local history on every tick, so `envelopes.is_empty()` is false after the first message or commit.
- **Sync resends full history each tick**, against a 4 MiB P2P body limit (`MAX_P2P_BODY_BYTES`). Large Circles will eventually exceed it.
- **`list_messages` returns only the newest 200 messages** (`MESSAGE_LIST_LIMIT`), oldest first, in the order this node stored them. Older ones stay in `chat.db`, but the UI cannot load them yet, and a row leaves the feed once 200 newer messages exist.
- **Member lists do not converge.** Processing a remote commit updates the epoch but not `circle_members`. Existing members therefore do not record someone another member added, reject that person's sync requests, and do not mark remote evictions.
- In dark mode, only inviters issue discovery keys, to their invitees. Nothing gives the inviter or other members a key for the invitee's onion, so direct Tor sync runs from invitee to inviter.
- Eviction calls `revoke_peer_clients` by `peer_id` alone, so it removes that peer's Tor access for every Circle shared with this node.
- `remove_member` has no role check. The UI hides "Evict" for stewards, but the route does not enforce it. `steward_only` is checked when inviting, but no code path sets that policy.
- Lantern tags and tokens change with each MLS epoch. A member who missed a commit still derives the old tag, so may need a direct peer sync to catch up.
- `lanterns.auth_credential` is stored but unused; relay auth uses the MLS-derived token.
