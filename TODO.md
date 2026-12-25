# TODO — hearth

> Task list for AI coding agents and humans. Written from the source at commit `1a69ed1`; no build or test was run while writing it.
> Sections 1–3 are features Brandon asked for. They do not exist yet, so every route, table, and test name marked *(new)* is a proposal.
> Section 4 comes from `FEATURE_MAP.md` §5 and the code. Some of its tasks block feature work; see the order below.

## Bot workflow (verification-first)

1. Read `FEATURE_MAP.md` and this `TODO.md` before changing anything.
2. Pick **one** unchecked task (the smallest useful slice). Check its "Needs" line, then write a brief plan before coding.
3. Work on a new branch. Keep the diff small and focused on that task.
4. Run the real verification commands from `FEATURE_MAP.md` §4 and record the result:
   - `cargo test` for every change. Run one test with `cargo test <test_name>`.
   - `cargo run`, then open `http://127.0.0.1:3000`, for UI or sync changes. Needs network for Tor.
   - `cargo run -- --mode lantern` for relay changes. Also needs Tor.
   - If you could not run something, say so. Never report an unrun check as passing.
5. Mark the task `[x]` with the date and evidence: command + result, and commit SHA. Add a row to the Run log.
6. Update `FEATURE_MAP.md` if behavior, files, or commands changed.
7. Open a PR for review. Never merge, never deploy, never push to `main`/`master`.
8. Never commit secrets or runtime data: `chat.db`, `lantern.db`, `identity.key`, `mls_store.json`, `vault.salt`, `*.tmp`. Refer to environment variables by name only.

**Rules that apply to every feature below**

- **UI assets come in threes.** The page loads `assets/app.min.js` and `assets/style.min.css`, and gzip clients get the `.gz` copies. Edit the source, run `scripts/build-assets.sh` to regenerate `.min` and `.gz`, then hard-refresh (assets are cached for 7 days). See M4.
- **Schema changes** go in `init_circle_tables` (`src/circles.rs`), not `src/db.rs` or `migrations/`. `CREATE TABLE IF NOT EXISTS` will not add columns to an existing table; follow the `ALTER TABLE` pattern already in that function.
- **New UI routes** go on `ui_app` only. Never add them to `p2p_app`, which Tor peers can reach.
- **Render user content with `textContent`.** The CSP blocks inline scripts and external hosts.

**Suggested order:** P1 → rest of section 1 → section 3 → M3 → section 2. P1 is shared by all three features. Profiles are much smaller than video, and video is blocked on M3.

## 1. Add polling feature

Goal: a Circle member can create a poll, vote, see results, and close it, all through the existing encrypted envelope and sync path.

**Design and data model**

- [x] **P1. Add a typed payload inside the encrypted message (shared by sections 1–3).** Add an optional, `#[serde(default)]` payload field to `CircleInnerMessage` in `src/circles.rs`, and keep `content` as readable fallback text for older nodes.
  - Keep the outer `CircleEnvelopeWire.kind` as `"app_message"`. `process_envelope` stores that literal, so a new outer kind would change the recomputed envelope ID, and Lanterns can read `kind`.
  - Parse in two steps (e.g. `serde_json::Value` first). An unknown payload type must still be stored, because an envelope that fails JSON decoding is never recorded as known and is sent again on every sync.
  - Verify: `cargo test`, with new tests that an old-format message still decodes and an unknown payload type falls back to `content`.
  - Done 2026-12-25 on `feat/media-sharing-design-p1` (see the PR for the commit SHA): `InnerPayload` and `CircleInnerMessage::decode`. `cargo test`: 25 passed, 0 failed, including 5 new tests.
  - The payload is decoded but **not stored**, and MLS cannot decrypt an envelope twice. P3 and U2 must save what they need when the message arrives, as V4 now does for attachment manifests.
- [ ] **P2. Define the poll events and their merge rules.** Three payloads: create, vote, close. Proposed rules, since nodes can receive events in different orders:
  - The poll ID is the create event's `envelope_id`. Voter and closer identity come from the MLS-authenticated sender, never from a claimed name.
  - Each vote carries a per-voter sequence number. The highest wins, with `envelope_id` as tie-break. Do not order by `client_timestamp` (one-second resolution, set by the sender) or `rowid` (differs per node).
  - Only the poll's author can close it. The close event lists the vote envelope IDs it counted, so every node reaches the same final tally.
  - Verify: rules written as doc comments next to the payload types and reviewed in the PR.
- [ ] **P3. Add poll tables to `init_circle_tables`.** Proposed: `circle_polls` and `circle_poll_votes` *(new)*, keyed by `circle_id` plus poll ID.
  - Do not add a foreign key from votes to polls, because a vote can arrive before its poll.
  - Store votes outside `circle_messages`, so they do not use up the 200-row window (M1).
  - Verify: `cargo test`, with a new test that runs `init_circle_tables` twice on one database.

**Engine (`src/circles.rs`)** — Needs: P1–P3

- [ ] **P4. Add create, vote, and close methods to `CircleEngine`.** Extract the shared encrypt/pad/store steps from `send_message` rather than copying them.
  - Write the sender's own event to the local tables at send time, as `send_message` does. A node cannot decrypt its own MLS messages later.
  - Validate question length, option count, and option index, and cap totals so events stay in a small padding bucket.
  - Verify: `cargo test`, with new tests for valid and invalid input.
- [ ] **P5. Apply received poll events in `process_envelope`.** Keep the existing check that `author_peer_id` matches the MLS sender. Hold votes for unknown polls without counting them, and ignore closes from anyone but the author.
  - Verify: new two- and three-engine tests using `make_engine` and `mem_pool`: a vote arriving before its poll, a changed vote, a duplicate envelope, a forged close, and the same tally from different delivery orders.
- [ ] **P6. Tally by MLS-authenticated `peer_id`, not by `circle_members`.** Member lists do not converge (M2), so filtering votes through that table would give different totals on different nodes.
  - Verify: extend the P5 test so one voter is missing from another node's `circle_members`.
- [ ] **P7. Seal poll content at rest.** Seal the question, options, and vote choices with `seal_db_text`, using a distinct AAD per field.
  - Verify: new test modeled on `circle_messages_are_encrypted_at_rest_in_sqlite_when_vault_enabled`.
- [ ] **P8. Decide how polls interact with Bridges.** Proposed: `bridge_share_message` rejects non-text payloads, since it would otherwise forward only the fallback text.
  - Verify: extend `bridge_share_enforces_author_shareable_consent`.

**Routes (`src/main.rs`)** — Needs: P4–P6

- [ ] **P9. Add UI routes on `ui_app`** *(new)*: `GET`/`POST /circles/:id/polls`, `POST /circles/:id/polls/:poll_id/vote`, `POST /circles/:id/polls/:poll_id/close`. Follow `send_circle_message_handler`. No P2P route is needed; `/api/v1/circle/sync` already carries the envelopes.
  - Verify: `cargo test`, then create, vote, and close with `curl` against a running node.

**UI (`templates/index.html`, `assets/app.js`, `assets/style.css`)** — Needs: P9

- [x] **P10. Stop `renderMessages` from rebuilding the whole feed every 2.5 s.** It clears `#message-feed` on each refresh, which would reset a half-completed vote and restart a playing video. Update rows by `envelope_id` instead. Video (V9) needs this too.
  - Verify: manual. Select text in a message, wait 5 s, and confirm the selection survives while new messages still appear.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`. `renderMessages` matches rows by `data-envelope-id`, adds new ones, updates changed text in place, and removes rows no longer listed. `selectCircle` clears the previous Circle's rows, and a late response for a Circle already left is ignored.
  - Evidence: headless Chrome against a live local node, 20 of 20 checks passed. The same row nodes and a text selection survived 6.5 s of refreshes, and a test video in a row kept playing. The old assets lose the row nodes in the same test.
- [ ] **P11. Add the create form and poll card.** Show question, options, tally, your vote, and open/closed state, with "Close poll" for the author only.
  - State that votes are **not anonymous**: members can see who voted for what.
  - State that results are provisional until the poll closes, because delivery follows the sync interval.
  - Regenerate `.min` and `.gz` files.
  - Verify: manual, in day and night themes and at a narrow width, with no CSP errors in the console.

**End to end**

- [ ] **P12. Handle members who join mid-poll.** They cannot decrypt earlier epochs, so they will not see polls created before they joined. Proposed for v1: document this and suggest creating a new poll.
  - Verify: new test that a post-join member ignores a vote for an unseen poll without error.
- [ ] **P13. Test a poll between two real nodes**, including one offline node catching up through a Lantern. UI port 3000 is hardcoded, so this needs two hosts or M15.
  - Verify: manual; record both nodes' final tallies in the Run log.

## 2. Add video sharing

Goal: a member can share a short video in a Circle, and others can play it in the UI.

**Why this cannot simply be a large message**

| Limit today | Source | Effect on video |
| :--- | :--- | :--- |
| 512 KiB largest padding bucket | `PADDING_BUCKETS`, `src/circles.rs` | Roughly 380 KiB of raw video per envelope after base64 in JSON |
| 4 MiB P2P request body | `MAX_P2P_BODY_BYTES`, `src/main.rs` | About 5 full-size envelopes per request |
| Full history re-sent every tick | Sync worker in `main` | A few video chunks would push **every** later sync over 4 MiB, so text would stop too |
| 200 envelopes / 16 MiB per Lantern tag | `src/lantern.rs` | About 23 full-size envelopes, shared with all messages in that epoch |
| Default axum body limit on UI routes (2 MB) | `ui_app` sets no `DefaultBodyLimit` | Uploads need their own limit |

**Design** — settle this before writing code

- [x] **V1. Write a short design and get Brandon's approval on it.** Recommended approach: send a small encrypted *manifest* through the normal envelope path (P1), and transfer the encrypted video chunks **separately**, outside `circle_envelopes`.
  - The manifest holds a random per-file key, size, MIME type, chunk count, and a BLAKE3 hash per chunk.
  - The alternative, video chunks as ordinary envelopes, needs no new protocol but grows the history permanently and fills Lantern quotas.
  - Choose a maximum file size and a per-Circle storage cap.
  - Verify: design and Brandon's decision recorded in the PR.
  - Done 2026-12-25: `docs/design/media-sharing.md`, approved by Brandon with all recommended defaults.
  - The manifest and sending parts are built (engine only, no route): `AttachmentManifest`, `store_upload`, and `CircleEngine::send_attachment`. Evidence is under V4.
- [x] **V2. Decide how chunks travel in dark mode.** Direct Tor sync currently runs only from invitee to inviter, so a pull-only design cannot deliver an invitee's video to the inviter, and two invitees can only exchange chunks through a shared peer. The design needs push, pull, and store-and-forward, or M13 first.
  - Verify: design covers inviter → invitee, invitee → inviter, and invitee → invitee.
  - Done 2026-12-25: `docs/design/media-sharing.md` §6, approved by Brandon: pull, push, and store-and-forward through members, without waiting for M13. Implemented in V6, which tests all three directions. Differences from the design are listed at the top of §6.
- [x] **V3. Document the privacy costs.** Large transfers are visible as traffic bursts despite padding and cover traffic. Video files can contain location and device metadata. Eviction cannot revoke a file key already received.
  - Verify: covered in the V1 design, with matching warning text in the UI.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`: `docs/design/media-sharing.md` §13, approved by Brandon. The "send a file" panel shows its warning before sending, plus the no-passphrase sentence when that applies, and the card shows the "before downloading" text. Photos are re-encoded without metadata unless "Send original" is ticked.
  - Evidence: headless Chrome: both texts present; a JPEG with EXIF arrived without it, upright, and byte-identical with "Send original".

**Storage and at-rest encryption** — Needs: V1

- [x] **V4. Add attachment tables to `init_circle_tables`.** Proposed: `circle_attachments` (manifest, transfer state) and `circle_attachment_chunks` (BLOBs) *(new)*. Keeping chunks in `chat.db` avoids a new runtime directory that `.gitignore` would need to cover.
  - Verify: `cargo test`, with a new store/read/delete test.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`. Both tables are in `init_circle_tables`; the storage code is in `src/attachments.rs`. `process_envelope` stores a valid manifest in the same transaction as the envelope and message, and `send_attachment` does the same for the sender. An invalid manifest stores the message only.
  - The 100 MiB file limit and 1 GiB per-Circle cap are enforced in `store_upload`, and the cap also in `reserve_download`. The delete route and UI came with V11, and the relay cap with V6.
  - Evidence: `cargo test`: 47 passed, 0 failed, 0 ignored, 17 of them for attachments. They include `storing_reading_and_deleting_attachments`, `init_twice_keeps_attachments_and_startup_deletes_unfinished_uploads`, `attachment_manifest_is_stored_by_sender_and_receiver`, `invalid_attachment_manifest_stores_the_message_but_no_attachment`, and `circle_cap_counts_stored_chunks_and_open_downloads`.
- [x] **V5. Seal chunks and file keys at rest.** Add a binary counterpart to `seal_db_text` in `src/vault.rs` that uses the cached `db_key`, with attachment ID and chunk index as AAD. Do not call `seal_bytes` per chunk: it runs Argon2id (64 MiB) every time.
  - Verify: new vault tests for round trip, wrong passphrase, and swapped chunks.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`: `seal_db_bytes` and `open_db_bytes`. Chunks and the manifest, including `file_key`, are sealed. Without a passphrase they are stored as they are, so `file_key` is readable in `chat.db`.
  - Evidence: `db_blob_encryption_round_trips_and_fails_closed`, `db_blobs_are_stored_as_is_without_a_passphrase`, `sealed_rows_cannot_be_swapped_tampered_with_or_opened_with_another_key`, and `attachments_are_sealed_at_rest_and_survive_reopening_the_database`, which searches the bytes of a real database file.

**Transfer** — Needs: M3, V1, V2, V4, V5 (the approved design needs M3 before release, not before development)

- [x] **V6. Add chunk transfer endpoints to `p2p_app`.** Requests must be signed like `CircleBatchSyncRequest`, come from an active member, and concern an attachment in that Circle.
  - Each request stays under `MAX_P2P_BODY_BYTES`. Transfers resume from missing chunks, and every chunk is checked against the manifest hash before storage.
  - `tor_post_json` and `lan_post_json` read whole text responses with no size cap, so either base64-encode chunks or add a size-capped binary helper.
  - Do not hold the `circle_engine` lock during network transfers.
  - Verify: `cargo test`, with new tests for non-member, evicted member, wrong Circle, corrupt chunk, oversize, and resume.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`: `wants`, `pull`, and `push` under `/api/v1/circle/attachment/`, and a worker with its own Tor circuits, in `src/transfer.rs`. `src/peer_http.rs` has the size-capped HTTP client. `POST /circles/:id/attachments/:manifest_envelope_id/download` queues a download, with the same guard as upload.
  - Membership comes from `MlsGroup::members()`, so evictions and additions by any member count (M2).
  - Limits: 2 transfers at once, 1 per peer; 3 bad chunks from a peer end its use for that file; relay cap 256 MiB per node and 24 h, off with `HEARTH_ATTACHMENT_RELAY=0`.
  - Evidence: 22 tests in `src/transfer/tests.rs`, 3 in `src/peer_http.rs`, and 1 in `src/upload.rs`. They cover all three directions, a chain of four inviters, eviction and addition by a third node, wrong Circle, corrupt and unrequested chunks, oversize, stale and replayed requests, resume, and the relay rules. With checks removed one group at a time in a scratch copy, the matching tests failed.
  - Two real nodes moved a 3 MB file over Tor once M20 was fixed (Run log). Not tested: the largest file (V12), LAN, or memory use during a transfer.
- [x] **V7. Decide on Lantern support for attachments.** Proposed for v1: do not relay video through Lanterns, and show "waiting for a member who has this file". If they are supported later, use a separate quota so video cannot crowd out messages.
  - Verify: the existing `zero_knowledge_lantern_relays_offline_pq_messages_and_blocks_unauthorized_tokens` test still passes.
  - Done 2026-12-25: approved by Brandon, no Lantern relay in v1. Lanterns receive only `circle_envelopes`, which never hold chunks; `invitees_exchange_a_file_through_their_inviter` checks this, and the Lantern test passes. The "waiting for a member" text came with V10.

**UI and playback**

- [x] **V8. Add an upload route on `ui_app`** *(new)* with its own `DefaultBodyLimit`, chunking as it reads rather than buffering the whole file. The `multipart` axum feature is already enabled in `Cargo.toml` but unused.
  - **Check the request `Origin`, or require a custom header.** The UI has no authentication. JSON routes require a content type that triggers a browser preflight, but a multipart form does not, so any website could post to it.
  - Verify: `cargo test`, with new tests for size limit and foreign `Origin`, plus a manual upload.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`: `POST /circles/:id/attachments` in `src/upload.rs`. The page's upload panel came with V10.
  - Form fields: `author_name` (required), `caption`, `mime`, then `file`, which must be last. Returns `{manifest_envelope_id, message}`. Errors: 400 bad form, 403 guard, 404 unknown Circle, 413 over 100 MiB, 507 Circle cap reached.
  - Guard: `X-Hearth-Request: 1`, a `Host` of `127.0.0.1:3000` or `localhost:3000`, and, if `Origin` is sent, the same two with `http://`. `[::1]:3000` is refused, because the UI does not listen on it.
  - A disconnect deletes the partial upload: the request runs in its own task, which sees the body end early.
  - Evidence: `cargo test`: 56 passed, 0 failed, 0 ignored, 9 of them new in `src/upload.rs`, including a real-socket disconnect and a check that the P2P router returns 404. Live node with `curl`: see the Run log.
- [ ] **V9. Serve and play video from the local node.** Needs: P10. Add a `GET` attachment route *(new)* supporting HTTP Range requests, and play it in a `<video controls preload="metadata">` element.
  - Same-origin URLs work under the current CSP. `blob:` URLs do not, so avoid needing them.
  - Choose the response `Content-Type` from a fixed allowlist (e.g. MP4, WebM), never from the sender's claim. Serving sender-chosen HTML from the UI origin would be a security hole.
  - Verify: new Range and content-type tests, plus manual play and seek in Firefox and a Chromium browser.
  - **Built 2026-12-25 on `feat/media-sharing-design-p1`; open only for the Firefox check**, as Firefox was not available. `GET /circles/:id/attachments/:manifest_envelope_id/content` in `src/media.rs`: one decrypted chunk in memory at a time, type from the file's first bytes, `?download=1` to save. `security_headers` now keeps a policy the handler has set, and the page policy has `media-src 'self'`.
  - Evidence: 8 tests in `src/media.rs`: every Range row, ranges across chunk boundaries and in the last chunk, every signature, HTML and SVG claiming `video/mp4`, filenames, headers, and 409 before ready. Headless Chrome: MP4, WebM, MP3, M4A, Ogg, WAV, PNG, JPEG, WebP, and GIF load, and an MP4 seeks and plays for 9 s through the feed refreshes without a reset. Not run: Firefox, Safari, or 5 minutes of playback.
  - No video bytes were found in Chrome's profile directory after playback (`no-store`). Not checked: other browsers, or temporary files elsewhere.
- [x] **V10. Show transfer state and require a click to download.** States: not downloaded, progress, ready, failed, unavailable. Regenerate `.min` and `.gz` files.
  - Verify: manual, including stopping the sender mid-transfer and restarting it.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`: `GET /circles/:id/attachments`, `POST …/pause` (`…/download` resumes), and in `assets/app.js` the upload panel and attachment cards.
  - Evidence: tests `list_reports_every_state_and_progress`, `pause_and_resume_a_download`, and `every_state_changing_route_has_the_guard`. Two real nodes over Tor, each in headless Chrome: 25 of 25 checks for the sender and 17 of 17 for the receiver. With the sender killed at 3 of 23 chunks, nothing moved; after its restart the download finished in 63 s and the file was identical.
  - A pause lets a chunk already on its way arrive. "Failed" and "unavailable" were shown by editing the database, not by a real failure. `failed` has one cause today, a file that does not match its manifest; a full Circle is refused at the click, and the card shows that message.
- [x] **V11. Add delete and storage-cap enforcement.** Deleting removes local chunks only; the UI must say other members keep their copies.
  - Verify: new test that deletion removes the chunks and the cap rejects further downloads.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`: `DELETE /circles/:id/attachments/:manifest_envelope_id`, which also cancels a download. The page asks first and says other members keep their copies. The upload panel shows how much of the cap is used.
  - Deleted chunks are overwritten (`PRAGMA secure_delete`). Without it they stayed in `chat.db`, next to the kept manifest with their key. The database file does not shrink; the space is reused.
  - Evidence: `delete_removes_the_chunks_and_allows_another_download`, `deleting_overwrites_the_chunks_in_the_database_file` (confirmed to fail without the change), `circle_cap_counts_stored_chunks_and_open_downloads`, and `download_route_queues_once_and_has_the_same_guard` (507 at the cap).
  - Not built: refusing downloads when the disk is nearly full (design §12).
- [ ] **V12. Test a real transfer over Tor between two nodes**, and confirm text messages keep flowing during it.
  - Verify: manual; record file size, duration, and message delay in the Run log.

## 3. Add user profiles

Goal: each person has a display name, avatar, and short bio that other Circle members can see.

**Where identity lives today**

- `identity.key` holds the Ed25519 key. `derive_peer_id` turns its public half into the stable `peer_id`, which is embedded in each MLS credential (`PeerCredentialIdentity`) without a display name.
- `circle_members.display_name` is set when creating or joining a Circle and never updated.
- `localStorage` key `hearth_display_name` pre-fills the chat author field. Every message sends its own free-text `author_name`, so a member can post under any name, including someone else's.

**Design and data model**

- [ ] **U1. Decide the profile scope.** Recommended: one local default profile with optional per-Circle overrides. The same `peer_id` is already used in every Circle, but sharing an identical avatar and bio makes it easier for people to connect someone's Circles.
  - Nothing is shared until the user saves and chooses which Circles receive it.
  - Verify: decision recorded in the PR.
- [ ] **U2. Add profile tables to `init_circle_tables`.** Proposed: `local_profile` and `circle_member_profiles`, keyed by `(circle_id, peer_id)` *(new)*.
  - Use a separate table, not new `circle_members` columns. `accept_join_request` uses `INSERT OR REPLACE` on that table, which would erase them. Profiles must also be storable for members missing from it (M2).
  - Seal name, bio, and avatar with `seal_db_text`. Existing `display_name` columns stay plaintext, so say so in the docs.
  - Verify: `cargo test`, with new schema and at-rest encryption tests.

**Engine and sync (`src/circles.rs`)** — Needs: P1, U1, U2

- [ ] **U3. Add a profile-update payload.** It carries name, bio, avatar, and an increasing version number; the highest version wins. The subject is always the MLS-authenticated sender, so nobody can edit another member's profile.
  - Do not add profile fields to `CircleJoinRequest`, `CircleJoinResponse`, or `PeerCredentialIdentity`. Those are signed or credential formats.
  - Verify: new two-engine tests for update, stale version, and duplicate.
- [ ] **U4. Validate on send and on receive.** Limit name and bio length, and strip control and bidirectional-override characters. Accept only PNG, JPEG, or WebP avatars, checked by content; no SVG or remote URLs. Cap avatar size so an update fits the 64 KiB padding bucket after base64.
  - Verify: new tests for oversize, wrong type, and invalid text. A rejected profile must still leave its envelope stored, so it is not re-sent forever.
- [ ] **U5. Re-share profiles after someone joins.** New members cannot decrypt earlier epochs, so they would never see existing profiles. Proposed: send once per epoch that adds a member, with a random delay, since each update stays in history.
  - Verify: new three-engine test where Carol joins late and receives Alice's profile, with no repeat sends in the same epoch.

**Routes and UI** — Needs: U3, U4

- [ ] **U6. Add profile routes on `ui_app`** *(new)*: `GET`/`POST /profile`, and `GET /circles/:id/profiles` for members. The default 2 MB body limit is enough for avatars.
  - Verify: `cargo test`, plus a manual `curl` read and write.
- [ ] **U7. Add a profile editor.** Resize the avatar in the browser with a canvas, which also drops photo metadata. The CSP allows `data:` images but not `blob:`, so load the file with `FileReader` or `createImageBitmap`. Regenerate `.min` and `.gz` files.
  - Verify: manual, with a large photo that has location metadata; confirm the stored image has none.
- [ ] **U8. Move the display name from `localStorage` to the profile.** Pre-fill the profile once from `hearth_display_name`, then use it for the create, join, and chat forms.
  - Verify: manual, with an existing `hearth_display_name` and with a fresh browser profile.
- [ ] **U9. Show profiles in messages and the Members panel.** Look them up by `author_peer_id`, falling back to `author_name`. Always show the short peer ID and verified state near the name, because names are not unique and can be copied.
  - A name change must not clear or grant `verified`; Safety Numbers depend on keys, not names.
  - Verify: manual, with two members using the same name, plus a new test that a profile update leaves `verified` unchanged.
- [ ] **U10. Document profile privacy** in `README.md` and `FEATURE_MAP.md`: who receives a profile, what is sealed at rest, and that clearing a profile does not delete copies others already have.
  - Verify: docs match the merged behavior.

## 4. Known issues & maintenance

All fixes below are proposals. "Blocks" marks tasks that feature work depends on.

**Sync and data**

- [x] **M1. Return the newest messages from `list_messages`.** It uses `ORDER BY rowid ASC LIMIT 200`, so message 201 onward never reaches the UI. Proposed: select the newest 200, return them oldest-first, and add a "load older" cursor later.
  - Verify: new test with 201 messages; `cargo test`.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`. The limit is `MESSAGE_LIST_LIMIT` in `src/circles.rs`. The "load older" cursor is not built.
  - Evidence: `list_messages_returns_the_newest_messages_in_ascending_order` (205 messages, vault on, second Circle interleaved) fails with the old query and passes now. `cargo test`: 28 passed, 0 failed.
- [ ] **M2. Make member lists converge after remote commits.** `process_envelope` updates the epoch but not `circle_members`. As a result, sync requests from members added by someone else are rejected, and remote evictions are not marked. Proposed: after `merge_staged_commit`, compare the table with `group.members()`, whose credentials give peer ID, onion address, and key.
  - The credential has no display name or voucher. Use a placeholder name until a profile arrives (U3), and treat the authenticated committer as `vouched_by`.
  - Verify: extend `member_vouch_join_epoch_forward_secrecy_and_eviction` to check Alice's list after Bob adds Carol, and Bob's list after Alice evicts Carol.
- [ ] **M3. Send only missing envelopes, in batches under 4 MiB. (Blocks section 2.)** The worker sends full local history every tick; once that passes `MAX_P2P_BODY_BYTES`, the peer rejects the whole request. Proposed: exchange `known_envelope_ids` first, then send only what is missing. Also page the responses and Lantern pushes.
  - Preserve order, because commits must be applied in sequence.
  - Stop re-sending envelopes a peer can never decrypt, such as those from before it joined.
  - Verify: new test syncing over 4 MiB of history in several requests, each under the limit.
- [x] **M4. Add a documented way to regenerate `.min` and `.gz` assets. (Blocks reliable UI work.)** The minifier originally used was not recorded in the repo.
  - Verify: run it on unchanged sources, confirm the UI still works, and add the command to `FEATURE_MAP.md` §4.
  - Done 2026-12-25 on `feat/media-sharing-design-p1` (PR #4). Command: `scripts/build-assets.sh`. It runs `npx --yes esbuild@0.28.2 --minify --target=es2020`, then `gzip -9 -n`. Needs node/npm and GNU gzip; nothing is added to `Cargo.toml`.
  - Why esbuild: one pinned tool covers JS and CSS, and it parses the code rather than matching text. No tool tried reproduces the old files exactly; `rjsmin` 1.1.0–1.2.5 differs only in newlines for `app` and `flyover`, but does not shrink the shaders in `flyover_gl`.
  - Evidence: two runs gave identical SHA-256 sums; `node --check` passes on all three JS files. The old and new files have the same JS, shader, and CSS content apart from whitespace, comments, renamed local variables, and equivalent shorter syntax. Total `.min` size 299,885 → 252,676 bytes; `.gz` 85,422 → 81,966 bytes. `flyover_gl.min.js.gz` alone grew by 2,720 bytes, because esbuild leaves whitespace and comments in shader strings.
- [ ] **M5. Check whether messages sent during a membership change are lost.** The MLS configs in `create_circle` and `complete_join` do not set a past-epoch window, and nothing handles two members committing at once. Confirm the OpenMLS 0.9 defaults and write a test before proposing a fix. Keeping old epoch keys weakens forward secrecy.
  - Verify: new test that delivers an epoch N message after the commit to N+1, and one with two competing commits.

- [x] **M19. Stop a re-join from wiping the Circle's history.** (Found and fixed 2026-12-25.) `complete_join` ran `INSERT OR REPLACE INTO circles`, which deletes the existing row first. `ON DELETE CASCADE` then removed that Circle's envelopes, messages, members, invites, and Lanterns. It happened when a node that kept `chat.db` but lost `mls_store.json` was evicted and invited again.
  - Fix: both statements in `complete_join` are now `ON CONFLICT ... DO UPDATE` upserts. `created_at` is kept. A member's `verified` flag is kept only if their signing key is unchanged, because the response's member list is not signed (M10).
  - Evidence: `rejoining_a_circle_keeps_history_and_verified_members` fails on the old code (all rows gone) and passes now. `rejoining_clears_verified_when_a_members_key_changed` also passes. `cargo test`: 27 passed, 0 failed. On `feat/media-sharing-design-p1` (PR #4).
  - Side effect: member rows missing from the join response now survive a re-join, where the cascade used to delete them. See M2.

- [x] **M20. Move `tor_post_json` onto `post_capped`. (Blocks joining and all text sync over Tor.)** Found 2026-12-25. `tor_post_json` has two faults. It never calls `flush()`, and arti holds back the last partial cell until then, so the peer waits for the rest of the request and the call hangs with no timeout. It also reads to the end of the stream, which arti reports as an error when the peer closes with reason `MISC`, as our own onion service does.
  - Proposed: send through `post_capped` in `src/peer_http.rs`, which flushes, stops at `Content-Length`, and adds a size limit and deadline. Attachments depend on this, because manifests travel by text sync.
  - Evidence: against a real onion service, in a scratch copy, 100-byte and 5,000-byte requests both timed out after 25 s with the current code. With only a flush added, both failed with "END cell with reason MISC". With `post_capped`, both succeeded.
  - Verify: join and exchange messages between two real nodes.
  - Done 2026-12-25 on `feat/media-sharing-design-p1`: `tor_post_json` and `lan_post_json` both send through the new `peer_http::post_json`, which wraps `post_capped`. Any status but 200 is still an error naming the status.
  - Limits: 90 s for the whole request, including connecting; 64 MiB per response, because a sync response holds every envelope the caller lacks. The body buffer now grows as data arrives, so a peer cannot reserve memory by declaring a length.
  - Evidence: 4 new tests in `src/peer_http.rs` (peer resets or never closes, error statuses and malformed or chunked responses, timeouts, flush). Two real nodes over Tor joined, exchanged messages both ways, and moved a 3 MB attachment; see the Run log.
  - Left open: a response too large to arrive in 90 s fails on every round, since sync is not split into pages. Not tested: LAN sync between two machines, or Lantern push and pull over Tor.

**Privacy and security**

- [ ] **M6. Restore cover padding for Circles with history.** `sign_batch_sync_request` pads only when `envelopes` is empty, but the worker passes full history. M3 may resolve this, so do it afterward.
  - Verify: extend `batched_cover_sync_signs_and_verifies_idle_cover_padding` with a Circle that has messages but nothing new to send.
- [ ] **M7. Stop exposing the real `circle_id` to Lanterns, or correct the docs.** Pushed envelopes include `circle_id`, `epoch`, `kind`, and `parents` in the clear, contrary to comments in `src/lantern.rs` and `src/circles.rs`. The relay uses those fields to check envelope IDs, so a fix changes the wire format and needs a versioned design.
  - Verify: extend the Lantern test to assert that `lantern_store.envelope_json` does not contain the `circle_id`.
- [ ] **M8. Decide who may evict, and enforce it.** The UI hides "Evict" for stewards, but `remove_member` has no role check. A local check alone does not stop a modified node, so receivers would also need to validate commits.
  - Verify: new test for the chosen policy.
- [ ] **M9. Limit Tor revocation to one Circle.** `revoke_peer_clients` matches on `peer_id` alone, so eviction from one Circle removes that peer's access for all shared Circles.
  - Verify: extend `authorize_bind_and_revoke_persists_in_sqlite` with a peer in two Circles.
- [ ] **M10. Cover the join response's member list with its signature.** `CircleJoinResponse::canonical_bytes` omits `members`, which `complete_join` stores as received. Proposed: check each entry against the MLS group's credentials, which avoids a wire format change.
  - Verify: new test that a join response with an altered member key is rejected.
- [ ] **M11. Consider `Host` and `Origin` checks on the UI router.** It has no authentication and `security_headers` checks neither, which leaves DNS rebinding as a possible risk. Only the attachment upload and download routes check them so far; see `check_local_ui_request` in `src/upload.rs`.
  - Verify: new tests that local requests pass and foreign `Host`/`Origin` values are rejected.
- [ ] **M12. Ignore vault temp files.** `write_secret_file` stages to `identity.tmp` and `mls_store.tmp`, which `.gitignore` does not cover.
  - Verify: `git check-ignore identity.tmp mls_store.tmp` prints both names.
- [ ] **M13. Design two-way reachability in dark mode.** Only inviters issue discovery keys, so inviters and other members cannot reach an invitee directly. Proposed: exchange client keys through an encrypted payload (P1) after joining.
  - Verify: design reviewed first, then a manual test between two real nodes with `HEARTH_RESTRICTED_DISCOVERY` at its default.

**Cleanup and developer experience**

- [ ] **M14. Remove dead database code, with Brandon's approval.** `src/db.rs` is not compiled, and `migrations/` is referenced only by it. Update the `README.md` layout and `FEATURE_MAP.md` too.
  - Verify: `cargo test`, and a search for `db.rs` and `migrations/` finds no stale references.
- [ ] **M15. Make the UI port configurable.** Port 3000 is hardcoded, so two full nodes cannot run on one host, which makes P13 and V12 harder. Keep the bind address fixed at `127.0.0.1`.
  - Verify: manual, running two nodes from separate working directories.
- [ ] **M16. Add versions to asset URLs.** Assets are cached for 7 days under fixed names, so users can keep running old JavaScript after an update.
  - Verify: manual; change an asset and confirm a normal reload picks it up.
- [ ] **M17. Correct stale docs.** `README.md` still mentions `encryption.key`, which no current code creates, and tests for "signed identity cards" that are not in the current suite.
  - Verify: every file and feature named in `README.md` exists in the code.
- [ ] **M18. Decide what to do with unused surface area.** Nothing in the repo calls `POST /api/v1/circle/envelope`, `lanterns.auth_credential` is stored but unused, `steward_only` is checked but never set, and attached Lanterns cannot be detached. For each: finish it, remove it, or document it.
  - Verify: `cargo test`, and `FEATURE_MAP.md` matches the outcome.

## Run log

| Date | Task | Branch / PR | Verification | Notes |
| :--- | :--- | :--- | :--- | :--- |
| 2026-12-25 | P1; V1–V3 design draft | `feat/media-sharing-design-p1` (no PR yet) | `cargo build`: OK, no new warnings (1 existing, `BridgeShareAttestation::verify` unused). `cargo test`: 25 passed, 0 failed, 0 ignored (20 existing, 5 new). `cargo clippy --all-targets`: no new warnings (same 4 pre-existing as `main`; the payload on `CircleMessageRecord` is boxed to avoid `large_enum_variant`). Not run: `cargo run` / live Tor | V1–V3 stay open until Brandon approves the design. P10 not done: neither `rjsmin` 1.3.0 nor `jsmin` 3.0.1 reproduces `assets/app.min.js` exactly (M4). |
| 2026-12-25 | M19 (`complete_join` data loss) | `feat/media-sharing-design-p1`, PR #4 | `cargo build`: OK (1 existing warning). `cargo test`: 27 passed, 0 failed, 0 ignored (25 existing, 2 new); the history test was confirmed to fail on the old code. `cargo clippy --all-targets`: the same 4 existing warnings. Not run: `cargo run` / live Tor | Also marked the media design approved by Brandon. |
| 2026-12-25 | M4 (asset build) | `feat/media-sharing-design-p1`, PR #4 | `scripts/build-assets.sh` run twice: byte-identical. `node --check`: OK for all 3 JS files. Headless Chrome with a stub server, old and new assets: no JS errors, 17/17 shader programs link, Canvas fallback draws, identical computed styles. Not run: against a live node, or in Firefox | esbuild 0.28.2 through `npx`. Sources unchanged; all 8 generated files changed. |
| 2026-12-25 | M1 (newest 200 messages) | `feat/media-sharing-design-p1`, PR #4 | `cargo build`: OK (1 existing warning). `cargo test`: 28 passed, 0 failed, 0 ignored (27 existing, 1 new); the new test was confirmed to fail with the old query. `cargo clippy --all-targets`: the same 4 existing warnings. Live node: a Circle with 205 messages lists 5–204 in order | "Load older" not built, so messages before the newest 200 cannot be seen in the UI. |
| 2026-12-25 | P10 (keep feed rows) | `feat/media-sharing-design-p1`, PR #4 | `scripts/build-assets.sh` run; only the `app` assets changed. `cargo run` binary with live Tor, one node, headless Chrome: 20 of 20 checks passed (row identity, selection, playing video, bridge select, Circle switching, empty state, scrolling, late responses). No console errors except a 404 for `/favicon.ico`, which the old assets also cause. Not run: Firefox or Safari, two real nodes, or with WebGL on (software WebGL stalled the page in this environment, so the Canvas fallback ran) | Checks used a throwaway script that is not in the repo. |
| 2026-12-25 | V4 and V5 (attachment storage and at-rest sealing) | `feat/media-sharing-design-p1`, PR #4 | `cargo build`: OK (1 existing warning). `cargo test`: 47 passed, 0 failed, 0 ignored (28 existing, 19 new, shared with the next row). `cargo clippy --all-targets`: the same 4 existing warnings. Not run: `cargo run` / live Tor | New module `src/attachments.rs`. Uploads left unfinished are deleted at startup. |
| 2026-12-25 | Attachment manifest and sending (design §3; engine only) | `feat/media-sharing-design-p1`, PR #4 | Same run as above. Two in-process engines exchange a manifest and its chunks, and the file hash matches. Not run: two real nodes, or a 100 MiB file (limits are tested with small values and a size check) | No HTTP route, transfer, or UI yet. Until V8, nothing outside tests sends an attachment. |
| 2026-12-25 | V8 (upload route) | `feat/media-sharing-design-p1`, PR #4 | `cargo build`: OK (1 existing warning). `cargo test`: 56 passed, 0 failed, 0 ignored (47 existing, 9 new). `cargo clippy --all-targets`: the same 4 existing warnings. Live node over Tor, debug build, `curl`: 403 for a missing header, foreign or `null` `Origin`, and foreign `Host`; 404 on the P2P port; 200 for 5 MB (1 s) and exactly 100 MiB (20 s); 413 for one byte more, and for 115 MB with and without a declared length; a disconnect removed its 11 stored chunks. Peak memory rose from 77 to 93 MB. A 3 MB JSON message still gets 413. Not run: a browser, two real nodes, a live 507, or live with `HEARTH_PASSPHRASE` | P2P handlers now take a small `P2pState`, so tests can build the P2P router without Tor. New dev-dependency `tower` (already in `Cargo.lock`). |
| 2026-12-25 | V2, V6, V7 (chunk transfer between members) | `feat/media-sharing-design-p1`, PR #4, `72c2039` | `cargo build`: OK (1 existing warning). `cargo test`: 82 passed, 0 failed, 0 ignored (56 existing, 26 new). `cargo clippy --all-targets`: the same 4 existing warnings. Over real Tor, in a scratch copy: the new HTTP client sent 525,000 bytes to an onion service and got the same bytes back, in 3.5 s once connected. Live node over Tor, one node, `curl`: the download route returns 409 for an own file and 403 without its header; on the P2P port, malformed wants get 400, a non-member's pull 403, an oversize push 413, and the download route 404. Not run: two real nodes, LAN, or a transfer of the largest file | Found M20: `tor_post_json` fails over Tor. Not fixed here, as it is outside this task. |
| 2026-12-25 | M20 (`tor_post_json` and `lan_post_json` on `post_capped`) | `feat/media-sharing-design-p1`, PR #4, `2554181` | `cargo build`: OK (1 existing warning). `cargo test`: 86 passed, 0 failed, 0 ignored (82 existing, 4 new). `cargo clippy --all-targets`: the same 4 existing warnings. Echo onion service over real Tor: `tor_post_json` returned 100-byte, 5,000-byte, and 1.5 MB payloads intact in 11.8, 1.6, and 14.4 s. Two real nodes over Tor on one host, 10 s sync interval, discovery open: join 8.2 s, both messages on both nodes 10 s after sending, a 3 MB attachment `ready` 21 s after it was queued, and a reused invite refused with 502 `HTTP 403 Forbidden`. Dark mode: the first join, seconds after both nodes restarted, hit the 90 s limit, and a retry with the same invite took 11.8 s; a later join with a new invite took 10.0 s. Messages synced both ways each time. Not run: LAN between machines, Lantern over Tor, `HEARTH_PASSPHRASE`, or a browser | The second node was a scratch build with UI port 3001, as 3000 is fixed (M15), and each node had its own `XDG_DATA_HOME` and `XDG_CACHE_HOME`, as arti's state is per user, not per directory. |
| 2026-12-25 | V3, V9, V10, V11 (serving, transfer controls, UI, delete) | `feat/media-sharing-design-p1`, PR #4, `a3dfe2d` | `cargo build`: OK (1 existing warning). `cargo test`: 99 passed, 0 failed, 0 ignored (86 existing, 13 new). `cargo clippy --all-targets`: the same 4 existing warnings. `scripts/build-assets.sh` run twice: identical output, and each `.gz` matches its file. Two real nodes over Tor on one host, discovery open, 5 s sync interval: `curl` for Range, headers, guard, and P2P 404s; headless Chrome on both nodes, 42 of 42 checks; an 11.2 MB video downloaded, paused, resumed, played, deleted, and downloaded again. 100 MiB file on one node: three simultaneous reads, one of them slow, did not raise peak memory (112 MB). Not run: Firefox or Safari, WebGL on, dark mode, LAN, `HEARTH_PASSPHRASE` live, or a 100 MiB transfer between nodes (V12) | The secure delete was added after the live runs, so only tests cover it. The second node was a scratch build on port 3001 (M15). Browser checks used a throwaway script that is not in the repo. |
| 2026-12-25 | Independent re-check of V9, V10, V11 after commit `a3dfe2d` | `feat/media-sharing-design-p1`, PR #4 | `cargo test`: 99 passed, 0 failed, 0 ignored. `cargo clippy --all-targets`: the same 4 existing warnings. `scripts/build-assets.sh` left every generated file unchanged. One live node (debug build, Tor bootstrapped, UI on 127.0.0.1:3000), `curl`: upload of an MP4, a PNG, and an HTML file named `fake.mp4`; upload without `X-Hearth-Request` and with a foreign `Origin` both 403; full GET 200 `video/mp4`, `inline`, `nosniff`, `no-store`, `sandbox` CSP, byte-identical; `Range: bytes=100-199`, `bytes=-50`, and `bytes=55000-` each 206 with exactly those bytes; `bytes=999999-` 416; `?download=1` gives `attachment`; the HTML file is `application/octet-stream` + `attachment`; DELETE without the header 403, with it 200, and content afterwards 409; content and list on the P2P port 404. Headless Chrome (WebGL disabled, since software WebGL stalls the page here): the `<video controls preload="metadata">` played to 2.5 s of 4 s and seeked to the end without being replaced; an HTML file got no player; a JPEG carrying an EXIF/GPS marker, sent from the Attach panel, was stored as a 780-byte JFIF with no EXIF and no marker; the panel showed the privacy warning and the no-passphrase sentence; Delete asked "Other members keep their copies" and removed the player. Only console error: 404 `/favicon.ico`. Not run by this re-check: two nodes over Tor, Firefox, Safari | The two-node results above come from the earlier run's throwaway script. |
