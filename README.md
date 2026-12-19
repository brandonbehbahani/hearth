# 🔥 Hearth

**A local-first, community-built communication system outside the trustless internet.**

Hearth lets small groups of real people build private, human-verified **Circles** over Tor—with zero central servers, no cloud hosting, no open scraping surface, and hybrid post-quantum group encryption built for the age of AI.

---

## Why Hearth?

Modern online spaces default to centralized platforms, public social graphs, and open discovery—making communities easy targets for AI bot swarms, impersonation, mass scraping, and metadata surveillance.

Hearth flips those defaults:
- **Human-verified trust graphs (`MemberVouch`):** No open auto-discovery. Every newcomer joins via a single-use, cryptographically signed invite, and the Circle permanently records *who vouched for whom*.
- **Dark by default (Tor v3 Restricted Discovery):** Nodes embed [Arti](https://gitlab.torproject.org/tpo/core/arti) and encrypt their onion descriptors for authorized peers only. Uninvited scanners and crawlers cannot even discover your node's introduction points.
- **Hybrid Post-Quantum Group Encryption:** Every Circle uses [OpenMLS](https://openmls.tech/) (RFC 9420) with **X-Wing (`ML-KEM-768 + X25519`)**, **256-bit `ChaCha20-Poly1305`**, **`SHA-384`**, and **`ML-DSA-44`** signatures—protecting against both classical and future "harvest now, decrypt later" quantum threats.
- **Strict Join-Epoch Forward Secrecy:** New members only see messages from the epoch they join. Removing a member advances the epoch and revokes their Tor discovery key live.
- **Local-First & Zero External Dependencies:** Runs as a single Rust binary with a local SQLite database and a local-only web UI (`127.0.0.1:3000`) with vendored assets and strict CSP headers—no external CDNs.

---

## Core Vocabulary

| Concept | Role | Status |
| :--- | :--- | :--- |
| **Circle** | An invite-only, hybrid PQ encrypted community group with `MemberVouch` admission and causal DAG sync. | Implemented |
| **Lantern** | An optional, always-on, zero-knowledge relay (`--mode lantern`) that stores opaque padded envelopes under blinded MLS-exported tags with rotating auth tokens, TTL, and quotas. | Implemented |
| **Bridge** | Explicit, consent-gated links between Circles: signed `VouchedIntroduction` URIs and opt-in `BridgeShare` cross-posts (`shareable: true`) that keep each Circle's interior private. | Implemented |

---

## Architecture Overview

```mermaid
flowchart LR
    Browser["Local Browser\nhttp://127.0.0.1:3000"] --> UI["Local UI Server\n(CSP + Vendored HTMX)\n/, /circles/*, /assets/*"]
    UI --> Engine["CircleEngine (OpenMLS)\nML-KEM-768+X25519 · ML-DSA-44"]
    Engine --> DB[("SQLite (chat.db)\nCircles · Members · DAG Envelopes")]
    Engine --> Vault["Vault (Argon2id + ChaCha20)\nidentity.key · mls_store.json"]

    TorNet(("Tor Network\nRestricted Discovery")) <--> P2P["Internal P2P Listener\n127.0.0.1:<ephemeral>\n/api/v1/circle/* ONLY"]
    P2P --> Engine
```

### Network & Process Isolation
Hearth runs **two completely separate HTTP servers**:
1. **Local UI (`127.0.0.1:3000`)** — serves the web interface and local Circle management endpoints. It is **never** exposed to Tor.
2. **Tor P2P Listener (`127.0.0.1:<ephemeral>`)** — receives incoming Tor onion service streams and exposes **only** authenticated P2P protocol routes (`/api/v1/circle/join`, `/api/v1/circle/envelope`, `/api/v1/circle/sync`, and legacy `/api/sync`) with a 4 MiB body limit.

---

## Security & AI-Age Defenses

| Layer | Implementation | Protection |
| :--- | :--- | :--- |
| **Group Confidentiality** | OpenMLS `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` | Hybrid classical + post-quantum forward secrecy and post-compromise healing via TreeKEM. |
| **Authentication & Provenance** | Ed25519 `PeerId` (`BLAKE3` derived) bound into MLS `BasicCredential` leaf nodes + `ML-DSA-44` | Prevents impersonation, message forgery, and unauthenticated key overwrites. |
| **Admission Control** | Signed single-use, expiring `hearth://circle-invite/v1/...` URIs; secrets stored as `BLAKE3` hashes | Stops Sybil/bot swarms and replay attacks; preserves `vouched_by` accountability. |
| **Network Privacy** | Embedded Arti Tor v3 + Restricted Discovery (`descriptor:x25519:...`) with live `reconfigure()` | Hides IP/social graphs and makes nodes unreachable to uninvited scanners/crawlers. |
| **Traffic Analysis Resistance** | Fixed-bucket payload padding (`1 / 4 / 16 / 64 / 512 KiB`) + 30s batched Circle DAG sync | Obscures exact message sizes and improves offline delivery resilience. |
| **Secrets & DB at Rest** | `HEARTH_VAULT_V1` (Argon2id 64 MiB + ChaCha20-Poly1305) + `HEARTH_DB_V1` per-row ChaCha20-Poly1305 bound to `envelope_id` AAD | Seals `identity.key`, `encryption.key`, `mls_store.json`, AND `circle_messages.content` in `chat.db`; fails closed on wrong passphrase. |
| **Local Web UI** | Vendored `htmx.min.js`, zero external CDNs, `script-src 'self'`, `allowEval: false`, `textContent` DOM rendering | Blocks XSS, supply-chain leaks, and accidental external metadata leakage. |

> [!NOTE]
> **Known Current Limitations (In Progress):**
> - Metadata columns in `chat.db` (such as Circle names and display names) remain unencrypted SQLite columns while `circle_messages.content` and all key files are AEAD-encrypted when `HEARTH_PASSPHRASE` is set.
> - Live send still performs direct peer fan-out alongside the 30-second batched sync; pure batched sync + cover traffic is planned for stronger timing-correlation resistance.
> - Legacy global peer endpoints (`/send`, `/api/sync`) remain available during migration and will be retired once Circles fully replace global chat.
> - Hearth is an experimental community project and has **not** undergone a formal third-party cryptographic audit.

---

## Quick Start

### Prerequisites
- **Rust 1.91+** (`rustc` and `cargo`)
- Internet access for initial Tor bootstrapping via embedded Arti

### 1. Run Hearth

**Windows (PowerShell):**
```powershell
# Recommended: encrypt identity.key, encryption.key, and mls_store.json at rest
$env:HEARTH_PASSPHRASE = "choose-a-strong-passphrase"

# Tor v3 Restricted Discovery (dark mode) is ON by default.
# Set to "0" only if you explicitly want open onion discovery for testing:
# $env:HEARTH_RESTRICTED_DISCOVERY = "0"

cargo run
```

**macOS / Linux (Bash/Zsh):**
```bash
export HEARTH_PASSPHRASE="choose-a-strong-passphrase"
cargo run
```

Wait for Arti to bootstrap Tor (~15–60 seconds on first launch), then open:
**`http://127.0.0.1:3000`**

The header badges show your live security posture:
- **`ML-KEM-768+X25519 · ChaCha20 · ML-DSA-44`** — Active hybrid PQ MLS ciphersuite
- **`VAULT: SEALED`** (or `UNLOCKED` if `HEARTH_PASSPHRASE` was not set)
- **`TOR: DARK`** (Tor v3 Restricted Discovery active)

### 2. Create a Circle & Vouch for a Friend
1. Under **Create Circle**, enter a Circle name (e.g., `Neighborhood`) and your display name, then click **Create Circle**.
2. Click **Issue Vouch Invite** to generate a single-use `hearth://circle-invite/v1/...` URI (valid 24 hours).
   - When `TOR: DARK` is active, Hearth automatically generates a Tor v3 Client Auth keypair, authorizes it on your running onion service live, and embeds the secret key inside the signed invite URI.
3. Share that URI with your friend out-of-band (in person, Signal, QR code, etc.).
4. On your friend's Hearth node, paste the URI under **Join (MemberVouch)** and click **Join Circle**.
   - Their node installs your Tor discovery key automatically, connects over Tor, exchanges a fresh hybrid PQ MLS `KeyPackage`, and joins at the new epoch.
5. Open **Members** to inspect each member's role, join epoch, and `vouched_by` provenance—or click **Evict** to advance the MLS epoch and revoke their Tor discovery key live.

### 3. Run an Always-On Zero-Knowledge Lantern Relay (Optional)

Any community member with a Raspberry Pi or home server can run a zero-knowledge Lantern relay for offline delivery:

```bash
cargo run -- --mode lantern
```

It prints a `hearth-lantern` `.onion` address and stores only opaque, blinded, padded envelopes in `./lantern.db` (zero MLS keys, 14-day TTL, per-Circle quota). Attach its `.onion` address inside any Circle's **Lanterns** panel.

---

## Running Tests

Hearth includes unit and in-memory SQLite integration tests covering onion validation, signed identity cards, key pinning, forgery/impersonation rejection, Argon2id vault encryption, Tor restricted-discovery configuration, multi-Circle isolation, `MemberVouch` onboarding, join-epoch-only forward secrecy, and post-eviction security:

```bash
cargo test
```

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HEARTH_PASSPHRASE` | *(unset)* | Passphrase used by Argon2id + ChaCha20-Poly1305 to seal `identity.key`, `encryption.key`, and `mls_store.json`. Automatically migrates existing plaintext key files and fails closed if a sealed file is opened without the right passphrase. |
| `HEARTH_RESTRICTED_DISCOVERY` | `1` (enabled) | Enables Tor v3 Client Authorization (dark mode). Set to `0`, `false`, or `off` to disable. |
| `HEARTH_MODE` | *(unset)* | Set to `lantern` (or pass `--mode lantern`) to run as a headless zero-knowledge Lantern relay. |
| `RUST_LOG` | `hearth=debug` | Standard `tracing_subscriber` log filter. |

---

## Project Layout

```text
Hearth/
├── src/
│   ├── main.rs        # Bootstrapping, isolated UI/P2P routers, --mode lantern daemon, CSP middleware, sync workers
│   ├── circles.rs     # Multi-Circle SQLite schema, hybrid PQ OpenMLS engine, MemberVouch protocol, DAG envelopes
│   ├── lantern.rs     # Zero-knowledge store-and-forward Lantern relay (blinded tags, MLS-exported tokens, TTL/quotas)
│   ├── bridges.rs     # Cross-Circle VouchedIntroduction URIs and consent-gated BridgeShare attestations
│   ├── tor_auth.rs    # Tor v3 Restricted Discovery config, live reconfigure, and client keystore management
│   └── vault.rs       # Argon2id + ChaCha20-Poly1305 at-rest key & SQLite message encryption
├── templates/
│   ├── index.html     # Local Circle UI with security posture badges and MemberVouch forms
│   ├── peer_list.html # Legacy peer list partial
│   └── message_list.html
├── assets/
│   ├── app.js         # CSP-strict frontend logic (no inline JS, no eval, textContent rendering)
│   ├── htmx.min.js    # Vendored HTMX 1.9.10 (zero external CDN requests)
│   └── style.css      # Monochrome terminal styling
├── migrations/        # Initial SQLite schema reference
└── Cargo.toml
```

### HTTP Endpoints

**Local UI (`127.0.0.1:3000` only):**
- `GET /` — Main Circle web interface
- `GET /circles` / `POST /circles` — List Circles (with member provenance) or create a new Circle
- `POST /circles/:id/invite` — Issue a signed single-use `MemberVouch` invite URI (and authorize a Tor client key)
- `POST /circles/join` — Redeem a `MemberVouch` invite URI over Tor
- `GET /circles/:id/messages` / `POST /circles/:id/messages` — Read or send hybrid PQ MLS encrypted messages
- `POST /circles/:id/remove` — Evict a member (rotates MLS epoch + revokes Tor discovery key)
- `GET /circles/:id/lanterns` / `POST /circles/:id/lanterns` — List or attach zero-knowledge Lantern relays for a Circle
- `POST /circles/:id/bridge-share` — Consent-gated `BridgeShare` of a `shareable: true` message into another Circle
- `POST /bridges/introduction` / `POST /bridges/verify-introduction` — Issue or verify signed `hearth://bridge-intro/v1/...` cross-Circle introductions

**Tor P2P Listener (internal ephemeral port, Tor-facing only):**
- `POST /api/v1/circle/join` — Redeem a valid `MemberVouch` invite and return an MLS `Welcome` + `Commit`
- `POST /api/v1/circle/envelope` — Receive and verify an MLS `Commit` or `ApplicationMessage` envelope
- `POST /api/v1/circle/sync` — Authenticated batched Circle DAG reconciliation for active members
- `POST /api/v1/lantern/push` / `POST /api/v1/lantern/pull` — Zero-knowledge Lantern relay endpoints (exposed only in `--mode lantern`)

---

## Roadmap

- [x] Tor v3 embedded onion service (`arti-client`) & isolated local UI vs. P2P listeners
- [x] Signed `IdentityCard` + `SyncPayload` + message signature verification & TOFU key pinning
- [x] Vendored frontend assets + strict `Content-Security-Policy`
- [x] Multi-Circle schema + Hybrid Post-Quantum OpenMLS (`ML-KEM-768 + X25519` + `ML-DSA-44`)
- [x] `MemberVouch` single-use invite URIs, join-epoch-only forward secrecy, and member eviction
- [x] Argon2id + ChaCha20-Poly1305 at-rest key vault (`HEARTH_PASSPHRASE`)
- [x] Tor v3 Restricted Discovery (Client Authorization) with live reconfiguration + 30s batched Circle sync
- [x] AEAD-encrypt `circle_messages.content` at rest in `chat.db` (`HEARTH_DB_V1`, bound to `envelope_id` AAD)
- [x] **Lanterns (`--mode lantern`):** Always-on zero-knowledge store-and-forward relays with MLS-exported blinded tags, rotating tokens, TTL, and quotas
- [x] **Bridges:** Cross-Circle `VouchedIntroduction` URIs and consent-gated `BridgeShare` cross-posts
- [ ] Retire legacy global chat endpoints and add cover traffic / pure batched send mode
- [ ] **Local / Off-Grid Transport:** Optional LAN mDNS sync alongside Tor + Tor pluggable transports/bridges
- [ ] QR code rendering/scanning for in-person `MemberVouch` onboarding and safety-number verification
