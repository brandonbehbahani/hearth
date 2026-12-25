//! Several nodes in one process. Only the network between them is replaced: requests go through
//! the real P2P router, and a node can connect only where dark mode would let it.

use super::*;
use crate::attachments::tests::{info, sample_file};
use crate::attachments::{
    get_attachment, missing_chunks, read_plain_chunk, reserve_download, AttachmentLimits,
};
use crate::circles::ProcessedEnvelopeOutcome;
use crate::peer_http::post_tcp;
use axum::body::Body;
use futures::future::BoxFuture;
use sqlx::sqlite::SqlitePoolOptions;
use std::net::SocketAddr;
use tower::ServiceExt;

const CHUNK: usize = LARGE_CHUNK_BYTES as usize;

#[derive(Default)]
struct Net {
    routers: HashMap<String, Router>,
    /// `(from, to)`: who can connect to whom.
    links: HashSet<(String, String)>,
    /// Peers whose pull replies are altered on the way out.
    corrupt: HashSet<String>,
    /// Chunk requests that still work before every connection fails.
    chunks_left: Option<usize>,
    /// Every request that reached a node: from, to, path, status.
    log: Vec<(String, String, String, u16)>,
}

type SharedNet = Arc<StdMutex<Net>>;

struct TestTransport {
    from: String,
    engine: Arc<Mutex<CircleEngine>>,
    net: SharedNet,
}

impl PeerTransport for TestTransport {
    fn post<'a>(
        &'a self,
        peer: &'a PeerAddr,
        request: PeerRequest<'a>,
    ) -> BoxFuture<'a, Result<PeerResponse, String>> {
        Box::pin(async move {
            // Fails if the caller still holds the engine lock while using the network
            let lock = tokio::time::timeout(Duration::from_secs(20), self.engine.lock()).await;
            drop(lock.expect("the engine is locked during a request"));
            let (router, corrupt) = {
                let mut net = self.net.lock().unwrap();
                if !net.links.contains(&(self.from.clone(), peer.peer_id.clone())) {
                    return Err("unreachable".into());
                }
                if request.path != WANTS_PATH {
                    if net.chunks_left == Some(0) {
                        return Err("connection lost".into());
                    }
                    net.chunks_left = net.chunks_left.map(|n| n - 1);
                }
                let corrupt = request.path == PULL_PATH && net.corrupt.contains(&peer.peer_id);
                (net.routers[&peer.peer_id].clone(), corrupt)
            };
            let (status, mut body) = call(router, request.path, request.body).await;
            self.net.lock().unwrap().log.push((
                self.from.clone(),
                peer.peer_id.clone(),
                request.path.to_string(),
                status.as_u16(),
            ));
            assert!(body.len() <= request.max_response_bytes, "{} response too long", request.path);
            if corrupt {
                *body.last_mut().unwrap() ^= 1;
            }
            let body = if status == StatusCode::OK { body } else { Vec::new() };
            Ok(PeerResponse { status: status.as_u16(), body })
        })
    }
}

async fn call(router: Router, path: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let request = Request::post(path)
        .header(header::CONTENT_LENGTH, body.len())
        .body(Body::from(body))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    let status = response.status();
    (status, to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec())
}

struct Node {
    peer_id: String,
    key: SigningKey,
    pool: SqlitePool,
    vault: Arc<Vault>,
    engine: Arc<Mutex<CircleEngine>>,
    transfers: Transfers,
    router: Router,
    transport: Arc<dyn PeerTransport>,
    net: SharedNet,
}

impl Node {
    async fn new(net: &SharedNet, seed: u8) -> Self {
        Self::with_config(net, seed, |_| {}).await
    }

    async fn with_config(net: &SharedNet, seed: u8, edit: impl FnOnce(&mut TransferConfig)) -> Self {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        crate::init_db(&pool).await.unwrap();
        let key = SigningKey::from_bytes(&[seed; 32]);
        let vault = Arc::new(crate::vault::test_vault(Some("passphrase")));
        let onion = format!("{}.onion", char::from(b'a' + seed).to_string().repeat(56));
        let engine = CircleEngine::new(onion, key.clone(), None, Some(vault.clone())).unwrap();
        let peer_id = engine.peer_id().to_string();
        let engine = Arc::new(Mutex::new(engine));
        // No waiting between rounds, so that tests control when they happen
        let mut config = TransferConfig {
            relay_enabled: true,
            relay_cap_bytes: RELAY_STORAGE_CAP_BYTES,
            interval: Duration::ZERO,
            chunks_per_exchange: CHUNKS_PER_EXCHANGE,
        };
        edit(&mut config);
        let transfers = Transfers::new(pool.clone(), Some(vault.clone()), engine.clone(), config);
        let state = crate::P2pState { pool: pool.clone(), circle_engine: engine.clone() };
        let router = crate::p2p_router(state, transfers.clone());
        net.lock().unwrap().routers.insert(peer_id.clone(), router.clone());
        let transport = Arc::new(TestTransport {
            from: peer_id.clone(),
            engine: engine.clone(),
            net: net.clone(),
        });
        Self { peer_id, key, pool, vault, engine, transfers, router, transport, net: net.clone() }
    }

    /// Bring in a new member, who can then connect to this node but not the other way round.
    async fn invite(&self, circle_id: &str, invitee: &Node) {
        let (invite, _) = self
            .engine
            .lock()
            .await
            .create_invite(&self.pool, circle_id, 3600, None)
            .await
            .unwrap();
        let request = invitee.engine.lock().await.build_join_request(&invite, "x").unwrap();
        let response =
            self.engine.lock().await.accept_join_request(&self.pool, &request).await.unwrap();
        invitee.engine.lock().await.complete_join(&invitee.pool, &invite, &response).await.unwrap();
        self.net.lock().unwrap().links.insert((invitee.peer_id.clone(), self.peer_id.clone()));
    }

    /// Upload a file and announce it. Returns its manifest envelope ID.
    async fn share(&self, circle_id: &str, data: &[u8]) -> String {
        let limits = AttachmentLimits::default();
        let vault = Some(&*self.vault);
        let upload =
            attachments::store_upload(&self.pool, vault, circle_id, info("a.mp4"), data, &limits)
                .await
                .unwrap();
        let (env, _) =
            self.engine.lock().await.send_attachment(&self.pool, "x", upload).await.unwrap();
        env.envelope_id
    }

    async fn att(&self, circle_id: &str, id: &str) -> StoredAttachment {
        get_attachment(&self.pool, Some(&self.vault), circle_id, id).await.unwrap().unwrap()
    }

    /// Click Download.
    async fn download(&self, circle_id: &str, id: &str) -> StoredAttachment {
        let att = self.att(circle_id, id).await;
        reserve_download(&self.pool, &att, &AttachmentLimits::default()).await.unwrap();
        self.att(circle_id, id).await
    }

    async fn chunk(&self, att: &StoredAttachment, index: u32) -> Vec<u8> {
        attachments::read_chunk(&self.pool, Some(&self.vault), att, index).await.unwrap().unwrap()
    }

    async fn chunk_count(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM circle_attachment_chunks")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn round(&self) {
        for session in self.transfers.run_round(&self.transport).await {
            session.await.unwrap();
        }
    }

    async fn assert_has_file(&self, circle_id: &str, id: &str, data: &[u8], purpose: Purpose) {
        let att = self.att(circle_id, id).await;
        assert_eq!((att.state, att.purpose), (TransferState::Ready, purpose));
        let mut copy = Vec::new();
        for index in 0..att.manifest.chunk_count {
            copy.extend(read_plain_chunk(&self.pool, Some(&self.vault), &att, index).await.unwrap());
        }
        assert!(copy == data, "the file differs");
    }

    /// A signed pull request from this node to `to`.
    fn pull_request(&self, to: &Node, circle_id: &str, id: &str, chunk_index: u32) -> AttachmentPullRequest {
        AttachmentPullRequest {
            circle_id: circle_id.into(),
            sender_peer_id: self.peer_id.clone(),
            recipient_peer_id: to.peer_id.clone(),
            manifest_envelope_id: id.into(),
            chunk_index,
            issued_at: unix_now(),
            signature: String::new(),
        }
        .sign(&self.key)
    }

    fn push_header(&self, to: &Node, circle_id: &str, id: &str, index: u32, chunk: &[u8]) -> AttachmentPushHeader {
        AttachmentPushHeader {
            circle_id: circle_id.into(),
            sender_peer_id: self.peer_id.clone(),
            recipient_peer_id: to.peer_id.clone(),
            manifest_envelope_id: id.into(),
            chunk_index: index,
            chunk_hash: hex::encode(blake3::hash(chunk).as_bytes()),
            issued_at: unix_now(),
            signature: String::new(),
        }
        .sign(&self.key)
    }

    fn wants_request(&self, to: &Node, circle_id: &str, wants: Vec<AttachmentWant>) -> AttachmentWantsRequest {
        AttachmentWantsRequest {
            circle_id: circle_id.into(),
            sender_peer_id: self.peer_id.clone(),
            recipient_peer_id: to.peer_id.clone(),
            nonce: "00".repeat(16),
            issued_at: unix_now(),
            wants,
            padding: String::new(),
            signature: String::new(),
        }
        .sign(&self.key)
    }

    async fn post_json(&self, path: &str, message: &impl Serialize) -> (StatusCode, Vec<u8>) {
        call(self.router.clone(), path, serde_json::to_vec(message).unwrap()).await
    }

    async fn post_push(&self, header: &AttachmentPushHeader, chunk: &[u8]) -> StatusCode {
        call(self.router.clone(), PUSH_PATH, encode_frame(header, chunk).unwrap()).await.0
    }
}

/// Deliver every envelope to every node, as text sync does over time.
async fn sync(nodes: &[&Node], circle_id: &str) {
    for from in nodes {
        for env in CircleEngine::list_envelopes(&from.pool, circle_id).await.unwrap() {
            for to in nodes {
                // Fails for a node's own messages and for those from before it joined
                let _ = to.engine.lock().await.process_envelope(&to.pool, &env).await;
            }
        }
    }
}

async fn create_circle(founder: &Node) -> String {
    let mut engine = founder.engine.lock().await;
    engine.create_circle(&founder.pool, "Files", "x").await.unwrap().circle_id
}

/// Alice invites Bob.
async fn two_nodes() -> (SharedNet, Node, Node, String) {
    let net = SharedNet::default();
    let (alice, bob) = (Node::new(&net, 1).await, Node::new(&net, 2).await);
    let circle = create_circle(&alice).await;
    alice.invite(&circle, &bob).await;
    (net, alice, bob, circle)
}

/// Alice invites Bob and Carol, who cannot reach each other.
async fn three_nodes() -> (SharedNet, Node, Node, Node, String) {
    let (net, alice, bob, circle) = two_nodes().await;
    let carol = Node::new(&net, 3).await;
    alice.invite(&circle, &carol).await;
    sync(&[&alice, &bob, &carol], &circle).await;
    (net, alice, bob, carol, circle)
}

fn allow_all_links(net: &SharedNet, nodes: &[&Node]) {
    for from in nodes {
        for to in nodes {
            net.lock().unwrap().links.insert((from.peer_id.clone(), to.peer_id.clone()));
        }
    }
}

fn requests(net: &SharedNet, path: &str) -> usize {
    net.lock().unwrap().log.iter().filter(|entry| entry.2 == path).count()
}

// --- Directions ---

#[tokio::test]
async fn invitee_pulls_a_file_from_their_inviter() {
    let (net, alice, bob, circle) = two_nodes().await;
    let data = sample_file(2 * CHUNK + 5);
    let id = alice.share(&circle, &data).await;
    sync(&[&alice, &bob], &circle).await;

    // Nothing moves until Bob asks for the file
    bob.round().await;
    alice.round().await;
    assert_eq!(bob.chunk_count().await, 0);

    bob.download(&circle, &id).await;
    alice.round().await;
    assert_eq!(bob.chunk_count().await, 0, "Alice cannot reach Bob");
    bob.round().await;
    bob.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;
    assert_eq!((requests(&net, PULL_PATH), requests(&net, PUSH_PATH)), (3, 0));

    // Done: later rounds move nothing
    bob.round().await;
    assert_eq!(requests(&net, PULL_PATH), 3);
}

#[tokio::test]
async fn invitee_pushes_a_file_their_inviter_wants() {
    let (net, alice, bob, circle) = two_nodes().await;
    let data = sample_file(2 * CHUNK + 5);
    let id = bob.share(&circle, &data).await;
    sync(&[&alice, &bob], &circle).await;

    bob.round().await;
    assert_eq!(alice.chunk_count().await, 0);
    alice.download(&circle, &id).await;
    bob.round().await;
    alice.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;
    assert_eq!((requests(&net, PULL_PATH), requests(&net, PUSH_PATH)), (0, 3));
}

#[tokio::test]
async fn invitees_exchange_a_file_through_their_inviter() {
    let (net, alice, bob, carol, circle) = three_nodes().await;
    let dave = Node::new(&net, 4).await;
    alice.invite(&circle, &dave).await;
    let nodes = [&alice, &bob, &carol, &dave];
    sync(&nodes, &circle).await;
    let data = sample_file(3 * CHUNK + 1);
    let id = bob.share(&circle, &data).await;
    sync(&nodes, &circle).await;

    carol.download(&circle, &id).await;
    // Carol's want reaches Alice, who asks everybody who calls. Dave does not have the file.
    carol.round().await;
    assert_eq!(alice.att(&circle, &id).await.purpose, Purpose::Relay);
    dave.round().await;
    assert_eq!(alice.chunk_count().await, 0);
    bob.round().await;
    alice.assert_has_file(&circle, &id, &data, Purpose::Relay).await;
    assert_eq!(carol.chunk_count().await, 0);
    carol.round().await;
    carol.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;

    // Alice's copy counts against the relay cap only, and Dave never fetched one
    let usage = attachments::circle_usage(&alice.pool, &circle).await.unwrap();
    assert_eq!((usage.stored, usage.reserved), (0, 0));
    for node in nodes {
        node.round().await;
    }
    assert_eq!(dave.chunk_count().await, 0);
    assert_eq!((requests(&net, PULL_PATH), requests(&net, PUSH_PATH)), (4, 4));
    assert!(net.lock().unwrap().log.iter().all(|(_, to, _, _)| *to == alice.peer_id));

    // Lanterns are sent the envelopes and nothing else, so they never get a chunk
    for node in nodes {
        let envelopes = CircleEngine::list_envelopes(&node.pool, &circle).await.unwrap();
        assert!(serde_json::to_vec(&envelopes).unwrap().len() < CHUNK);
    }

    // A day after the last want, Alice's copy is gone and Carol's is not
    sqlx::query("UPDATE circle_attachment_relay_wants SET last_wanted_at = last_wanted_at - 90000")
        .execute(&alice.pool)
        .await
        .unwrap();
    alice.round().await;
    assert_eq!(alice.chunk_count().await, 0);
    let att = alice.att(&circle, &id).await;
    assert_eq!((att.state, att.purpose), (TransferState::Remote, Purpose::None));
    carol.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;
}

#[tokio::test]
async fn wants_travel_up_and_down_a_chain_of_inviters() {
    let net = SharedNet::default();
    let mut nodes = Vec::new();
    for seed in 1..=4 {
        nodes.push(Node::new(&net, seed).await);
    }
    let circle = create_circle(&nodes[0]).await;
    for i in 1..nodes.len() {
        nodes[i - 1].invite(&circle, &nodes[i]).await;
        sync(&nodes.iter().take(i + 1).collect::<Vec<_>>(), &circle).await;
    }
    let all: Vec<_> = nodes.iter().collect();
    let data = sample_file(CHUNK + 1);
    let top = nodes[0].share(&circle, &data).await;
    let bottom = nodes[3].share(&circle, &data).await;
    sync(&all, &circle).await;

    nodes[3].download(&circle, &top).await;
    nodes[0].download(&circle, &bottom).await;
    for _ in 0..6 {
        for node in &nodes {
            node.round().await;
        }
    }
    nodes[3].assert_has_file(&circle, &top, &data, Purpose::Wanted).await;
    nodes[0].assert_has_file(&circle, &bottom, &data, Purpose::Wanted).await;
}

// --- Who may ask ---

/// Every request `from` could make about a file `to` has, or wants, is refused alike.
async fn assert_refused(from: &Node, to: &Node, circle: &str, id: &str, chunk: &[u8]) {
    let wants = from.wants_request(to, circle, vec![]);
    let pull = from.pull_request(to, circle, id, 0);
    let push = from.push_header(to, circle, id, 0, chunk);
    assert_eq!(to.post_json(WANTS_PATH, &wants).await, (StatusCode::FORBIDDEN, vec![]));
    assert_eq!(to.post_json(PULL_PATH, &pull).await, (StatusCode::FORBIDDEN, vec![]));
    assert_eq!(to.post_push(&push, chunk).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn only_members_of_the_current_group_are_answered() {
    let (net, alice, bob, carol, circle) = three_nodes().await;
    let all = [&alice, &bob, &carol];
    let has = alice.share(&circle, &sample_file(10)).await;
    let wanted = bob.share(&circle, &sample_file(10)).await;
    sync(&all, &circle).await;
    alice.download(&circle, &wanted).await;
    let chunk = bob.chunk(&bob.att(&circle, &wanted).await, 0).await;

    let mallory = Node::new(&net, 9).await;
    assert_refused(&mallory, &alice, &circle, &has, &chunk).await;
    assert_refused(&mallory, &alice, &circle, &wanted, &chunk).await;
    // Mallory signing as Bob
    let forged = bob.pull_request(&alice, &circle, &has, 0).sign(&mallory.key);
    assert_eq!(alice.post_json(PULL_PATH, &forged).await.0, StatusCode::FORBIDDEN);

    let ok = carol.pull_request(&alice, &circle, &has, 0);
    assert_eq!(alice.post_json(PULL_PATH, &ok).await.0, StatusCode::OK);

    // Bob, not Alice, evicts Carol. Alice's member list still says she is active (M2).
    let carol_id = carol.peer_id.clone();
    bob.engine.lock().await.remove_member(&bob.pool, &circle, &carol_id).await.unwrap();
    sync(&[&alice, &bob], &circle).await;
    let members = CircleEngine::list_members(&alice.pool, &circle).await.unwrap();
    assert!(members.iter().any(|m| m.peer_id == carol_id && m.status == "active"));
    assert_refused(&carol, &alice, &circle, &has, &chunk).await;
    assert_refused(&carol, &alice, &circle, &wanted, &chunk).await;
    // Bob evicted her himself
    assert_refused(&carol, &bob, &circle, &wanted, &chunk).await;
    // Once she learns of it, she refuses requests for that Circle too
    sync(&all, &circle).await;
    assert_refused(&bob, &carol, &circle, &has, &chunk).await;

    // Bob invites Dave. Alice's member list lacks him, but he is in the group.
    let dave = Node::new(&net, 4).await;
    bob.invite(&circle, &dave).await;
    sync(&[&alice, &bob, &dave], &circle).await;
    let members = CircleEngine::list_members(&alice.pool, &circle).await.unwrap();
    assert!(!members.iter().any(|m| m.peer_id == dave.peer_id));
    let ok = dave.pull_request(&alice, &circle, &has, 0);
    assert_eq!(alice.post_json(PULL_PATH, &ok).await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_attachment_is_reachable_only_through_its_own_circle() {
    let (_net, alice, bob, circle) = two_nodes().await;
    // Alice's other Circle, which Bob is not in, and a third they share
    let private = create_circle(&alice).await;
    let shared = create_circle(&alice).await;
    alice.invite(&shared, &bob).await;
    let data = sample_file(10);
    let secret = alice.share(&private, &data).await;
    let other = alice.share(&circle, &data).await;
    let chunk = alice.chunk(&alice.att(&private, &secret).await, 0).await;

    assert_refused(&bob, &alice, &private, &secret, &chunk).await;
    for (wrong_circle, id) in [(&circle, &secret), (&shared, &secret), (&shared, &other)] {
        let pull = bob.pull_request(&alice, wrong_circle, id, 0);
        assert_eq!(alice.post_json(PULL_PATH, &pull).await, (StatusCode::FORBIDDEN, vec![]));
        let push = bob.push_header(&alice, wrong_circle, id, 0, &chunk);
        assert_eq!(alice.post_push(&push, &chunk).await, StatusCode::FORBIDDEN);
        // Asking for it says no more than that Alice cannot help
        let want = AttachmentWant {
            manifest_envelope_id: id.clone(),
            missing: encode_bitmap(&[0], 1),
            hops_left: 4,
        };
        let (status, body) =
            alice.post_json(WANTS_PATH, &bob.wants_request(&alice, wrong_circle, vec![want])).await;
        assert_eq!(status, StatusCode::OK);
        let reply: AttachmentWantsResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!((reply.status[0].status, reply.status[0].held.as_str()), (WantStatus::Pending, ""));
    }
    let ok = bob.pull_request(&alice, &circle, &other, 0);
    assert_eq!(alice.post_json(PULL_PATH, &ok).await.0, StatusCode::OK);
}

#[tokio::test]
async fn stale_misdirected_and_badly_signed_requests_are_refused() {
    let (_net, alice, bob, carol, circle) = three_nodes().await;
    let id = alice.share(&circle, &sample_file(10)).await;
    let wanted = bob.share(&circle, &sample_file(10)).await;
    sync(&[&alice, &bob, &carol], &circle).await;
    alice.download(&circle, &wanted).await;
    let chunk = bob.chunk(&bob.att(&circle, &wanted).await, 0).await;

    for (offset, expected) in [
        (-595, StatusCode::OK),
        (595, StatusCode::OK),
        (-605, StatusCode::FORBIDDEN),
        (605, StatusCode::FORBIDDEN),
        (i64::MIN / 2, StatusCode::FORBIDDEN),
    ] {
        let issued_at = unix_now() + offset;
        let mut pull = bob.pull_request(&alice, &circle, &id, 0);
        pull.issued_at = issued_at;
        assert_eq!(alice.post_json(PULL_PATH, &pull.sign(&bob.key)).await.0, expected, "{offset}");
        let mut wants = bob.wants_request(&alice, &circle, vec![]);
        wants.issued_at = issued_at;
        assert_eq!(alice.post_json(WANTS_PATH, &wants.sign(&bob.key)).await.0, expected, "{offset}");
        if expected == StatusCode::FORBIDDEN {
            let mut push = bob.push_header(&alice, &circle, &wanted, 0, &chunk);
            push.issued_at = issued_at;
            assert_eq!(alice.post_push(&push.sign(&bob.key), &chunk).await, expected, "{offset}");
        }
    }
    assert_eq!(alice.att(&circle, &wanted).await.state, TransferState::Queued);

    // Changed after signing
    let mut stale = bob.pull_request(&alice, &circle, &id, 0);
    stale.issued_at += 1;
    assert_eq!(alice.post_json(PULL_PATH, &stale).await.0, StatusCode::FORBIDDEN);
    let mut unsigned = bob.pull_request(&alice, &circle, &id, 0);
    unsigned.signature.clear();
    assert_eq!(alice.post_json(PULL_PATH, &unsigned).await.0, StatusCode::FORBIDDEN);

    // Carol cannot pass on to Alice a request that Bob made to Carol
    let replayed = bob.pull_request(&carol, &circle, &id, 0);
    assert_eq!(alice.post_json(PULL_PATH, &replayed).await.0, StatusCode::FORBIDDEN);
    let own = alice.pull_request(&alice, &circle, &id, 0);
    assert_eq!(alice.post_json(PULL_PATH, &own).await.0, StatusCode::FORBIDDEN);

    // The same push works once it is fresh and intact
    let push = bob.push_header(&alice, &circle, &wanted, 0, &chunk);
    assert_eq!(alice.post_push(&push, &chunk).await, StatusCode::OK);
    assert_eq!(alice.att(&circle, &wanted).await.state, TransferState::Ready);
}

#[test]
fn signatures_cover_every_field() {
    fn check<T: SignedMessage + Serialize + DeserializeOwned>(message: T) {
        let key = SigningKey::from_bytes(&[1; 32]);
        let pk = hex::encode(key.verifying_key().to_bytes());
        let signed = serde_json::to_value(message.sign(&key)).unwrap();
        let verify = |v: &serde_json::Value| serde_json::from_value::<T>(v.clone()).unwrap().verify(&pk);
        verify(&signed).unwrap();
        let other = hex::encode(SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes());
        assert!(serde_json::from_value::<T>(signed.clone()).unwrap().verify(&other).is_err());

        let mut paths = Vec::new();
        collect(&signed, String::new(), &mut paths);
        assert!(paths.len() >= 6);
        for path in paths {
            let mut changed = signed.clone();
            let value = changed.pointer_mut(&path).unwrap();
            *value = match value {
                serde_json::Value::Number(n) => (n.as_i64().unwrap() + 1).into(),
                serde_json::Value::String(s) if s == "ready" => "pending".into(),
                serde_json::Value::String(s) => format!("{s}0").into(),
                other => panic!("unexpected {other}"),
            };
            assert!(verify(&changed).is_err(), "{path} is not signed");
        }
        // Removing an entry from any list
        for list in ["wants", "status"] {
            let mut changed = signed.clone();
            if let Some(items) = changed.get_mut(list) {
                items.as_array_mut().unwrap().pop();
                assert!(verify(&changed).is_err(), "{list} is not signed");
            }
        }
    }
    fn collect(value: &serde_json::Value, path: String, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                map.iter().for_each(|(k, v)| collect(v, format!("{path}/{k}"), out))
            }
            serde_json::Value::Array(items) => {
                items.iter().enumerate().for_each(|(i, v)| collect(v, format!("{path}/{i}"), out))
            }
            _ => out.push(path),
        }
    }

    let s = |s: &str| s.to_string();
    let want = AttachmentWant { manifest_envelope_id: s("e"), missing: s("AQ=="), hops_left: 3 };
    let status =
        AttachmentStatus { manifest_envelope_id: s("e"), status: WantStatus::Ready, held: s("AQ==") };
    check(AttachmentWantsRequest {
        circle_id: s("c"),
        sender_peer_id: s("a"),
        recipient_peer_id: s("b"),
        nonce: s("n"),
        issued_at: 5,
        wants: vec![want.clone(), want.clone()],
        padding: s("0"),
        signature: String::new(),
    });
    check(AttachmentWantsResponse {
        circle_id: s("c"),
        responder_peer_id: s("b"),
        nonce: s("n"),
        wants: vec![want.clone(), want],
        status: vec![status.clone(), status],
        padding: s("0"),
        signature: String::new(),
    });
    check(AttachmentPullRequest {
        circle_id: s("c"),
        sender_peer_id: s("a"),
        recipient_peer_id: s("b"),
        manifest_envelope_id: s("e"),
        chunk_index: 1,
        issued_at: 5,
        signature: String::new(),
    });
    check(AttachmentPushHeader {
        circle_id: s("c"),
        sender_peer_id: s("a"),
        recipient_peer_id: s("b"),
        manifest_envelope_id: s("e"),
        chunk_index: 1,
        chunk_hash: s("h"),
        issued_at: 5,
        signature: String::new(),
    });
}

// --- What may be delivered ---

#[tokio::test]
async fn unrequested_and_bad_chunks_are_not_stored() {
    let (_net, alice, bob, circle) = two_nodes().await;
    let id = bob.share(&circle, &sample_file(2 * CHUNK)).await;
    sync(&[&alice, &bob], &circle).await;
    let att = bob.att(&circle, &id).await;
    let chunks = [bob.chunk(&att, 0).await, bob.chunk(&att, 1).await];
    let push = |index: u32, chunk: &[u8]| bob.push_header(&alice, &circle, &id, index, chunk);
    let good = push(0, &chunks[0]);

    // Nobody asked, the user paused, or the only one who wants it is the sender
    assert_eq!(alice.post_push(&good, &chunks[0]).await, StatusCode::FORBIDDEN);
    let local_id = alice.download(&circle, &id).await.local_id;
    let set_state = |state: &'static str| {
        sqlx::query("UPDATE circle_attachments SET state = ? WHERE local_id = ?")
            .bind(state)
            .bind(local_id)
            .execute(&alice.pool)
    };
    set_state("paused").await.unwrap();
    assert_eq!(alice.post_push(&good, &chunks[0]).await, StatusCode::FORBIDDEN);
    attachments::delete_attachment_data(&alice.pool, local_id).await.unwrap();
    attachments::record_relay_want(&alice.pool, local_id, &bob.peer_id, 4, unix_now()).await.unwrap();
    assert_eq!(alice.post_push(&good, &chunks[0]).await, StatusCode::FORBIDDEN);
    assert_eq!(alice.chunk_count().await, 0);

    alice.download(&circle, &id).await;
    // Altered on the way: refused, but not held against Bob
    let mut altered = chunks[0].clone();
    altered[7] ^= 1;
    for _ in 0..5 {
        assert_eq!(alice.post_push(&good, &altered).await, StatusCode::BAD_REQUEST);
    }
    assert_eq!(alice.post_push(&good, &chunks[0]).await, StatusCode::OK);
    let (status, body) =
        call(alice.router.clone(), PUSH_PATH, encode_frame(&good, &chunks[0]).unwrap()).await;
    assert_eq!((status, body.as_slice()), (StatusCode::OK, &br#"{"status":"duplicate"}"#[..]));

    // Signed by Bob but wrong: another chunk, a corrupt one, and an index out of range
    for (index, chunk) in [(1, &chunks[0]), (1, &altered), (2, &chunks[1])] {
        assert_eq!(alice.post_push(&push(index, chunk), chunk).await, StatusCode::BAD_REQUEST);
    }
    // After three, even a good chunk from him is refused, and he is no longer asked
    assert_eq!(alice.post_push(&push(1, &chunks[1]), &chunks[1]).await, StatusCode::FORBIDDEN);
    assert!(alice.transfers.wants_for(&circle, &bob.peer_id).await.unwrap().is_empty());
    assert_eq!(alice.transfers.wants_for(&circle, "someone else").await.unwrap().len(), 1);
    assert_eq!(missing_chunks(&alice.pool, &alice.att(&circle, &id).await).await.unwrap(), [1]);
}

#[tokio::test]
async fn oversize_and_malformed_requests_are_rejected() {
    let (_net, alice, bob, circle) = two_nodes().await;
    let id = bob.share(&circle, &sample_file(CHUNK)).await;
    sync(&[&alice, &bob], &circle).await;
    alice.download(&circle, &id).await;
    let chunk = bob.chunk(&bob.att(&circle, &id).await, 0).await;
    let header = bob.push_header(&alice, &circle, &id, 0, &chunk);

    // Refused by the declared length, although the body never arrives
    for (path, max) in [
        (WANTS_PATH, MAX_WANTS_BYTES),
        (PULL_PATH, MAX_PULL_REQUEST_BYTES),
        (PUSH_PATH, MAX_FRAME_BYTES),
    ] {
        let endless = || Body::from_stream(futures::stream::pending::<Result<Vec<u8>, std::io::Error>>());
        let request = Request::post(path)
            .header(header::CONTENT_LENGTH, max + 1)
            .body(endless())
            .unwrap();
        let status = alice.router.clone().oneshot(request).await.unwrap().status();
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        let request = Request::post(path).body(endless()).unwrap();
        let status = alice.router.clone().oneshot(request).await.unwrap().status();
        assert_eq!(status, StatusCode::LENGTH_REQUIRED, "{path}");
        // A body longer than it claims
        let request = Request::post(path)
            .header(header::CONTENT_LENGTH, 10)
            .body(Body::from(vec![0u8; max + 1]))
            .unwrap();
        let status = alice.router.clone().oneshot(request).await.unwrap().status();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(call(alice.router.clone(), path, vec![]).await.0, StatusCode::BAD_REQUEST);
    }

    // One byte too many fits in the frame limit, so the chunk length has to catch it
    let mut long = chunk.clone();
    long.push(0);
    let signed_long = bob.push_header(&alice, &circle, &id, 0, &long);
    assert_eq!(alice.post_push(&signed_long, &long).await, StatusCode::BAD_REQUEST);

    let frame = encode_frame(&header, &chunk).unwrap();
    assert!(frame.len() <= MAX_FRAME_BYTES);
    let mut long_header = frame.clone();
    long_header[..4].copy_from_slice(&(MAX_FRAME_HEADER_BYTES as u32 + 1).to_be_bytes());
    let mut huge_header = frame.clone();
    huge_header[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    for bad in [&frame[..3], &frame[..50], &long_header, &huge_header, &[0; 4]] {
        assert!(decode_frame::<AttachmentPushHeader>(bad).is_err());
        assert_eq!(call(alice.router.clone(), PUSH_PATH, bad.to_vec()).await.0, StatusCode::BAD_REQUEST);
    }

    // Too many wants, or a bitmap that does not fit the file
    let want = |missing: String| AttachmentWant { manifest_envelope_id: id.clone(), missing, hops_left: 4 };
    let ok = want(encode_bitmap(&[0], 1));
    for (wants, expected) in [
        (vec![ok.clone(); MAX_WANTS], StatusCode::OK),
        (vec![ok; MAX_WANTS + 1], StatusCode::BAD_REQUEST),
        (vec![want(encode_bitmap(&[1], 2))], StatusCode::BAD_REQUEST),
        (vec![want(encode_bitmap(&[0], 9))], StatusCode::BAD_REQUEST),
        (vec![want("?".into())], StatusCode::BAD_REQUEST),
    ] {
        let request = bob.wants_request(&alice, &circle, wants);
        assert_eq!(alice.post_json(WANTS_PATH, &request).await.0, expected);
    }
    assert_eq!(alice.post_push(&header, &chunk).await, StatusCode::OK);
}

#[test]
fn bitmaps_round_trip_and_wants_messages_have_bucket_sizes() {
    for (indexes, count) in [(vec![], 1), (vec![0], 1), (vec![0, 7, 8, 199], 200), ((0..200).collect(), 200)] {
        assert_eq!(decode_bitmap(&encode_bitmap(&indexes, count), count), Some(indexes));
    }
    assert_eq!(encode_bitmap(&[0, 9], 10), BASE64_STANDARD.encode([1, 2]));

    let key = SigningKey::from_bytes(&[1; 32]);
    let id = "ab".repeat(32);
    let bitmap = encode_bitmap(&(0..200).collect::<Vec<_>>(), 200);
    for (n, expected) in [(0, 1024), (1, 1024), (32, 16384)] {
        let want = AttachmentWant { manifest_envelope_id: id.clone(), missing: bitmap.clone(), hops_left: 4 };
        let status =
            AttachmentStatus { manifest_envelope_id: id.clone(), status: WantStatus::Pending, held: bitmap.clone() };
        let mut response = AttachmentWantsResponse {
            circle_id: id.clone(),
            responder_peer_id: id.clone(),
            nonce: "00".repeat(16),
            wants: vec![want; n],
            status: vec![status; n],
            padding: String::new(),
            signature: String::new(),
        };
        response.padding = wants_padding(&response);
        assert_eq!(serde_json::to_vec(&response.sign(&key)).unwrap().len(), expected);
    }
}

// --- Interruptions and bad peers ---

#[tokio::test]
async fn a_dropped_connection_resumes_from_the_missing_chunks() {
    let (net, alice, bob, circle) = two_nodes().await;
    let data = sample_file(5 * CHUNK);
    let down = alice.share(&circle, &data).await;
    let up = bob.share(&circle, &data).await;
    sync(&[&alice, &bob], &circle).await;

    for (receiver, id, path) in [(&bob, &down, PULL_PATH), (&alice, &up, PUSH_PATH)] {
        let att = receiver.download(&circle, id).await;
        net.lock().unwrap().chunks_left = Some(2);
        bob.round().await;
        assert_eq!(missing_chunks(&receiver.pool, &att).await.unwrap().len(), 3);
        assert_eq!(receiver.att(&circle, id).await.state, TransferState::Downloading);

        net.lock().unwrap().chunks_left = None;
        bob.round().await;
        receiver.assert_has_file(&circle, id, &data, Purpose::Wanted).await;
        assert_eq!(requests(&net, path), 5, "no chunk is sent twice");
    }
}

#[tokio::test]
async fn a_peer_sending_bad_chunks_is_dropped_for_another_source() {
    let (net, alice, bob, carol, circle) = three_nodes().await;
    let all = [&alice, &bob, &carol];
    let data = sample_file(6 * CHUNK);
    let id = bob.share(&circle, &data).await;
    sync(&all, &circle).await;
    alice.download(&circle, &id).await;
    bob.round().await;

    // Carol can reach Alice, whose replies are corrupt, and nobody else
    net.lock().unwrap().corrupt.insert(alice.peer_id.clone());
    carol.download(&circle, &id).await;
    for _ in 0..4 {
        carol.round().await;
    }
    assert_eq!(requests(&net, PULL_PATH), MAX_BAD_CHUNKS as usize);
    assert_eq!(carol.chunk_count().await, 0);
    assert_eq!(carol.att(&circle, &id).await.state, TransferState::Queued);

    allow_all_links(&net, &all);
    carol.round().await;
    carol.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;
}

#[tokio::test]
async fn a_file_that_does_not_match_its_manifest_fails() {
    let (_net, alice, bob, circle) = two_nodes().await;
    let upload = attachments::store_upload(
        &bob.pool,
        Some(&bob.vault),
        &circle,
        info("a"),
        &sample_file(100)[..],
        &AttachmentLimits::default(),
    )
    .await
    .unwrap();
    // Bob announces a wrong whole-file hash; every chunk still matches
    let mut upload = upload;
    upload.manifest.file_hash = "00".repeat(32);
    let (env, _) = bob.engine.lock().await.send_attachment(&bob.pool, "Bob", upload).await.unwrap();
    let id = env.envelope_id.clone();
    let outcome = alice.engine.lock().await.process_envelope(&alice.pool, &env).await.unwrap();
    assert!(matches!(outcome, ProcessedEnvelopeOutcome::MessageStored(_)));

    alice.download(&circle, &id).await;
    bob.round().await;
    let att = alice.att(&circle, &id).await;
    assert_eq!(att.state, TransferState::Failed);
    assert_eq!(alice.chunk_count().await, 0);
}

#[tokio::test]
async fn a_file_completed_just_before_a_crash_is_verified_later() {
    let (_net, alice, bob, circle) = two_nodes().await;
    let data = sample_file(CHUNK + 1);
    let id = alice.share(&circle, &data).await;
    sync(&[&alice, &bob], &circle).await;
    let theirs = alice.att(&circle, &id).await;
    let att = bob.download(&circle, &id).await;
    for index in 0..2 {
        let chunk = alice.chunk(&theirs, index).await;
        attachments::store_received_chunk(&bob.pool, Some(&bob.vault), &att, index, &chunk).await.unwrap();
    }
    assert_eq!(bob.att(&circle, &id).await.state, TransferState::Downloading);
    bob.round().await;
    bob.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;
}

#[tokio::test]
async fn unreachable_and_older_peers_are_asked_less_often() {
    let net = SharedNet::default();
    let hour = |c: &mut TransferConfig| c.interval = Duration::from_secs(3600);
    let alice = Node::new(&net, 1).await;
    let bob = Node::with_config(&net, 2, hour).await;
    let circle = create_circle(&alice).await;
    alice.invite(&circle, &bob).await;
    alice.share(&circle, &sample_file(5)).await;
    sync(&[&alice, &bob], &circle).await;
    let peer = PeerAddr {
        peer_id: alice.peer_id.clone(),
        onion_address: format!("{}.onion", "b".repeat(56)),
    };
    let wait = || {
        let live = bob.transfers.live();
        live.backoff.get(&peer).map(|b| b.until.saturating_duration_since(Instant::now()))
    };

    // The first failure is retried in the next round, later ones wait up to the limit
    net.lock().unwrap().links.clear();
    bob.round().await;
    assert_eq!(wait(), Some(Duration::ZERO));
    bob.round().await;
    assert!(wait().unwrap() > MAX_BACKOFF - Duration::from_secs(60) && wait().unwrap() <= MAX_BACKOFF);
    assert!(bob.transfers.run_round(&bob.transport).await.is_empty());

    // A node without these routes answers 404
    bob.transfers.live().backoff.clear();
    allow_all_links(&net, &[&alice, &bob]);
    net.lock().unwrap().routers.insert(alice.peer_id.clone(), Router::new());
    bob.round().await;
    assert!(wait().unwrap() > UNSUPPORTED_RETRY - Duration::from_secs(60));

    // Success clears the record
    bob.transfers.live().backoff.clear();
    net.lock().unwrap().routers.insert(alice.peer_id.clone(), alice.router.clone());
    bob.round().await;
    assert_eq!(wait(), None);
}

// --- Relay rules ---

#[tokio::test]
async fn a_node_with_relaying_off_declines_and_holds_nothing() {
    let net = SharedNet::default();
    let alice = Node::with_config(&net, 1, |c| c.relay_enabled = false).await;
    let (bob, carol) = (Node::new(&net, 2).await, Node::new(&net, 3).await);
    let circle = create_circle(&alice).await;
    alice.invite(&circle, &bob).await;
    alice.invite(&circle, &carol).await;
    let all = [&alice, &bob, &carol];
    sync(&all, &circle).await;
    let data = sample_file(10);
    let id = bob.share(&circle, &data).await;
    sync(&all, &circle).await;

    let att = carol.download(&circle, &id).await;
    let want = AttachmentWant { manifest_envelope_id: id.clone(), missing: encode_bitmap(&[0], 1), hops_left: 4 };
    let request = carol.wants_request(&alice, &circle, vec![want]);
    let reply: AttachmentWantsResponse =
        serde_json::from_slice(&alice.post_json(WANTS_PATH, &request).await.1).unwrap();
    assert_eq!(reply.status[0].status, WantStatus::Declined);
    for _ in 0..3 {
        for node in all {
            node.round().await;
        }
    }
    assert_eq!((alice.chunk_count().await, carol.chunk_count().await), (0, 0));

    // Entries from before it was turned off are removed
    let local_id = alice.att(&circle, &id).await.local_id;
    attachments::record_relay_want(&alice.pool, local_id, &carol.peer_id, 4, unix_now()).await.unwrap();
    alice.round().await;
    assert_eq!(alice.att(&circle, &id).await.purpose, Purpose::None);

    // A file Alice asked for herself still reaches Carol
    alice.download(&circle, &id).await;
    bob.round().await;
    carol.round().await;
    carol.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;
    assert_eq!(att.purpose, Purpose::Wanted);
}

#[tokio::test]
async fn a_full_relay_refuses_new_files_until_an_old_one_is_idle() {
    let net = SharedNet::default();
    // Room for one of the two files
    let alice = Node::with_config(&net, 1, |c| c.relay_cap_bytes = 3 * CHUNK as u64).await;
    let (bob, carol) = (Node::new(&net, 2).await, Node::new(&net, 3).await);
    let circle = create_circle(&alice).await;
    alice.invite(&circle, &bob).await;
    alice.invite(&circle, &carol).await;
    let all = [&alice, &bob, &carol];
    sync(&all, &circle).await;
    let data = sample_file(2 * CHUNK);
    let first = bob.share(&circle, &data).await;
    let second = bob.share(&circle, &data).await;
    let own = bob.share(&circle, &data).await;
    sync(&all, &circle).await;
    alice.download(&circle, &own).await;

    carol.download(&circle, &first).await;
    carol.round().await;
    bob.round().await;
    alice.assert_has_file(&circle, &first, &data, Purpose::Relay).await;
    carol.download(&circle, &second).await;
    carol.round().await;
    carol.assert_has_file(&circle, &first, &data, Purpose::Wanted).await;
    let pushes = requests(&net, PUSH_PATH);
    bob.round().await;
    assert_eq!(requests(&net, PUSH_PATH), pushes, "Alice does not ask for what she cannot hold");
    // Nor does she take it if Bob sends it anyway
    let chunk = bob.chunk(&bob.att(&circle, &second).await, 0).await;
    let header = bob.push_header(&alice, &circle, &second, 0, &chunk);
    assert_eq!(alice.post_push(&header, &chunk).await, StatusCode::INSUFFICIENT_STORAGE);

    // Once nobody has wanted the first file for a while, it makes room. Alice's own file stays.
    let first_id = alice.att(&circle, &first).await.local_id;
    sqlx::query("UPDATE circle_attachment_relay_wants SET last_wanted_at = last_wanted_at - 700 WHERE local_id = ?")
        .bind(first_id)
        .execute(&alice.pool)
        .await
        .unwrap();
    bob.round().await;
    alice.assert_has_file(&circle, &second, &data, Purpose::Relay).await;
    assert_eq!(alice.att(&circle, &first).await.state, TransferState::Remote);
    alice.assert_has_file(&circle, &own, &data, Purpose::Wanted).await;
    carol.round().await;
    carol.assert_has_file(&circle, &second, &data, Purpose::Wanted).await;
}

#[tokio::test]
async fn relay_wants_lose_a_hop_and_are_not_sent_back() {
    let (_net, alice, bob, circle) = two_nodes().await;
    let id = bob.share(&circle, &sample_file(10)).await;
    sync(&[&alice, &bob], &circle).await;
    let local_id = alice.att(&circle, &id).await.local_id;
    let hops = |to: &'static str| {
        let (transfers, circle) = (alice.transfers.clone(), circle.clone());
        async move {
            let wants = transfers.wants_for(&circle, to).await.unwrap();
            wants.first().map(|(_, want)| want.hops_left)
        }
    };
    let record = |from: &'static str, hops: u8| {
        let pool = alice.pool.clone();
        async move { attachments::record_relay_want(&pool, local_id, from, hops, unix_now()).await.unwrap() }
    };

    assert!(record("x", 3).await);
    assert_eq!((hops("x").await, hops("y").await), (None, Some(2)));
    assert!(record("y", 200).await, "an absurd value is limited");
    assert_eq!((hops("x").await, hops("y").await, hops("z").await), (Some(3), Some(2), Some(3)));
    // The last hop can still be answered, but not passed on
    assert!(!record("y", 0).await);
    assert!(record("x", 1).await);
    assert_eq!(hops("z").await, Some(0));
    // Nobody needs it any more
    assert!(!record("x", 0).await);
    assert_eq!(alice.att(&circle, &id).await.purpose, Purpose::None);

    // A file the user asked for is wanted with all hops, and is never turned into a relay
    record("x", 4).await;
    alice.download(&circle, &id).await;
    assert!(!record("y", 4).await);
    assert_eq!(alice.att(&circle, &id).await.purpose, Purpose::Wanted);
    assert_eq!((hops("x").await, hops("z").await), (Some(4), Some(4)));
    // Unless one peer has all of it, in which case the others need not look for it
    alice.transfers.note_source(local_id, "x");
    assert_eq!((hops("x").await, hops("z").await), (Some(4), Some(0)));
}

#[tokio::test]
async fn relayed_file_becomes_the_users_own_when_they_download_it() {
    let (_net, alice, bob, carol, circle) = three_nodes().await;
    let data = sample_file(CHUNK + 1);
    let id = bob.share(&circle, &data).await;
    sync(&[&alice, &bob, &carol], &circle).await;
    carol.download(&circle, &id).await;
    carol.round().await;
    bob.round().await;

    // It has to fit the Circle's cap now, although nothing is missing
    let att = alice.att(&circle, &id).await;
    let small = AttachmentLimits { circle_cap_bytes: CHUNK as u64, ..Default::default() };
    assert!(reserve_download(&alice.pool, &att, &small).await.is_err());
    alice.download(&circle, &id).await;
    alice.round().await;
    alice.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;
    assert!(attachments::circle_usage(&alice.pool, &circle).await.unwrap().stored > 0);
    attachments::expire_relays(&alice.pool, unix_now() + 1_000_000).await.unwrap();
    alice.assert_has_file(&circle, &id, &data, Purpose::Wanted).await;
}

#[tokio::test]
async fn stalled_downloads_are_given_up_and_can_be_queued_again() {
    let (_net, alice, bob, circle) = two_nodes().await;
    let id = bob.share(&circle, &sample_file(10)).await;
    sync(&[&alice, &bob], &circle).await;
    alice.download(&circle, &id).await;
    sqlx::query("UPDATE circle_attachments SET updated_at = updated_at - 90000")
        .execute(&alice.pool)
        .await
        .unwrap();
    // Time spent switched off does not count
    attachments::touch_open_downloads(&alice.pool).await.unwrap();
    alice.round().await;
    assert_eq!(alice.att(&circle, &id).await.state, TransferState::Queued);
    attachments::expire_stalled_downloads(&alice.pool, unix_now() + 90_000).await.unwrap();
    assert_eq!(alice.att(&circle, &id).await.state, TransferState::Unavailable);
    alice.download(&circle, &id).await;
    bob.round().await;
    assert_eq!(alice.att(&circle, &id).await.state, TransferState::Ready);
}

// --- Real sockets, and the worker loop ---

struct TcpTransport(HashMap<String, SocketAddr>);

impl PeerTransport for TcpTransport {
    fn post<'a>(
        &'a self,
        peer: &'a PeerAddr,
        request: PeerRequest<'a>,
    ) -> BoxFuture<'a, Result<PeerResponse, String>> {
        Box::pin(async move {
            let addr = self.0.get(&peer.peer_id).ok_or("unreachable")?;
            post_tcp(*addr, &request).await
        })
    }
}

#[tokio::test]
async fn worker_moves_files_both_ways_over_http_while_messages_flow() {
    let (_net, alice, _, circle) = two_nodes().await;
    let net = SharedNet::default();
    let bob = Node::with_config(&net, 5, |c| {
        c.interval = Duration::from_millis(50);
        c.chunks_per_exchange = 2;
    })
    .await;
    alice.invite(&circle, &bob).await;
    // Takes three exchanges
    let big = sample_file(5 * CHUNK);
    let small = sample_file(CHUNK + 1);
    let down = alice.share(&circle, &big).await;
    let up = bob.share(&circle, &small).await;
    sync(&[&alice, &bob], &circle).await;
    bob.download(&circle, &down).await;
    alice.download(&circle, &up).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = alice.router.clone();
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let transport = Arc::new(TcpTransport(HashMap::from([(alice.peer_id.clone(), addr)])));
    let worker = bob.transfers.spawn_worker(transport);

    let mut sent_during_transfer = 0;
    tokio::time::timeout(Duration::from_secs(120), async {
        while alice.att(&circle, &up).await.state != TransferState::Ready
            || bob.att(&circle, &down).await.state != TransferState::Ready
        {
            let text = "still talking";
            bob.engine.lock().await.send_message(&bob.pool, &circle, "Bob", text, false).await.unwrap();
            sent_during_transfer += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the transfer did not finish");
    worker.abort();
    server.abort();
    assert!(sent_during_transfer > 1);
    bob.assert_has_file(&circle, &down, &big, Purpose::Wanted).await;
    alice.assert_has_file(&circle, &up, &small, Purpose::Wanted).await;
}
