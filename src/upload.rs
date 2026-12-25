//! Attachment routes for the local UI. Design: `docs/design/media-sharing.md` sections 9 and 11.
//!
//! - `POST /circles/:id/attachments`: upload a file and announce it to a Circle.
//! - `POST /circles/:id/attachments/:manifest_envelope_id/download`: queue a download, which the
//!   transfer worker then carries out.
//!
//! Add [`router`] to the UI router only, never to the P2P router, which Tor peers can reach.

use std::sync::Arc;

use axum::{
    extract::{multipart::Field, multipart::MultipartError, DefaultBodyLimit, Multipart, Path, Request, State},
    http::{header, HeaderMap, HeaderName, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use futures::TryStreamExt;
use serde::Serialize;
use sqlx::SqlitePool;
use tokio::sync::Mutex;
use tokio_util::io::StreamReader;

use crate::attachments::{self, AttachmentLimits, DownloadError, TransferState, UploadError, UploadInfo};
use crate::circles::{CircleEngine, CircleMessageRecord};
use crate::vault::Vault;

/// Room for multipart framing and the text fields, on top of the largest file.
const BODY_OVERHEAD_BYTES: u64 = 64 * 1024;
const MAX_TEXT_FIELD_BYTES: usize = 8 * 1024;

const REQUEST_HEADER: &str = "x-hearth-request";
/// The UI listens on 127.0.0.1 only, so `[::1]:3000` would be some other program.
const ALLOWED_HOSTS: [&str; 2] = ["127.0.0.1:3000", "localhost:3000"];
const ALLOWED_ORIGINS: [&str; 2] = ["http://127.0.0.1:3000", "http://localhost:3000"];

type HttpError = (StatusCode, String);

#[derive(Clone)]
pub struct UploadState {
    pub pool: SqlitePool,
    pub vault: Option<Arc<Vault>>,
    pub circle_engine: Arc<Mutex<CircleEngine>>,
    pub limits: AttachmentLimits,
}

impl UploadState {
    fn max_body_bytes(&self) -> u64 {
        self.limits.max_file_size() + BODY_OVERHEAD_BYTES
    }
}

#[derive(Serialize)]
struct UploadOutput {
    /// Identifies the attachment within its Circle.
    manifest_envelope_id: String,
    message: CircleMessageRecord,
}

pub fn router<S: Clone + Send + Sync + 'static>(state: UploadState) -> Router<S> {
    let body_limit = DefaultBodyLimit::max(state.max_body_bytes() as usize);
    // The guard is the outer layer, so a refused request's body is never read
    let route = post(upload_attachment)
        .layer(body_limit)
        .layer(middleware::from_fn(require_local_ui));
    let download = post(download_attachment).layer(middleware::from_fn(require_local_ui));
    Router::new()
        .route("/circles/:id/attachments", route)
        .route("/circles/:id/attachments/:manifest_envelope_id/download", download)
        .with_state(state)
}

// --- Request guard ---

/// Refuse requests that did not come from Hearth's own page. The UI has no login, and a browser
/// lets any website post a multipart form here without asking first.
async fn require_local_ui(req: Request, next: Next) -> Response {
    match check_local_ui_request(req.headers()) {
        Ok(()) => next.run(req).await,
        Err(reason) => (StatusCode::FORBIDDEN, reason).into_response(),
    }
}

/// The custom header stops forms, and cross-origin scripts because it needs a preflight. The
/// `Host` check stops DNS rebinding, where a hostile page counts as same-origin.
fn check_local_ui_request(headers: &HeaderMap) -> Result<(), &'static str> {
    if single_value(headers, HeaderName::from_static(REQUEST_HEADER)) != Some("1") {
        return Err("missing X-Hearth-Request header");
    }
    if !single_value(headers, header::HOST).is_some_and(|host| ALLOWED_HOSTS.contains(&host)) {
        return Err("host not allowed");
    }
    // Clients other than browsers, such as curl, send no Origin
    if headers.contains_key(header::ORIGIN)
        && !single_value(headers, header::ORIGIN).is_some_and(|o| ALLOWED_ORIGINS.contains(&o))
    {
        return Err("origin not allowed");
    }
    Ok(())
}

/// The header's value, or `None` if it is missing, repeated, or not text.
fn single_value(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    values.next().is_none().then(|| first.to_str().ok())?
}

// --- Upload ---

async fn upload_attachment(
    State(state): State<UploadState>,
    Path(circle_id): Path<String>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Result<Json<UploadOutput>, HttpError> {
    // Refuse a declared oversize body now, rather than after storing 100 MiB of it
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if declared.is_some_and(|len| len > state.max_body_bytes()) {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, state.limits.too_large_error()));
    }

    // axum drops this handler if the browser disconnects. The task lives on, sees the body end
    // early, and deletes the partial upload. A send that has started also runs to its end.
    tokio::spawn(receive_upload(state, circle_id, multipart))
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "upload failed".to_string()))?
        .map(Json)
}

async fn receive_upload(
    state: UploadState,
    circle_id: String,
    mut multipart: Multipart,
) -> Result<UploadOutput, HttpError> {
    let pool = &state.pool;
    let known: Option<i64> = sqlx::query_scalar("SELECT 1 FROM circles WHERE circle_id = ?")
        .bind(&circle_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db read circle failed: {e}")))?;
    if known.is_none() {
        return Err((StatusCode::NOT_FOUND, "circle not found".into()));
    }

    // The file is stored as it arrives, so everything about it has to come first
    let (mut author_name, mut caption, mut mime) = (None, None, None);
    let file = loop {
        let Some(field) = multipart.next_field().await.map_err(multipart_error)? else {
            return Err(bad_request("missing file field"));
        };
        let slot = match field.name() {
            Some("file") => break field,
            Some("author_name") => &mut author_name,
            Some("caption") => &mut caption,
            Some("mime") => &mut mime,
            _ => return Err(bad_request("unknown form field")),
        };
        if slot.replace(read_text(field).await?).is_some() {
            return Err(bad_request("repeated form field"));
        }
    };
    let author_name = author_name
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| bad_request("author_name is required, before the file field"))?;

    let name = file.file_name().unwrap_or_default().to_string();
    let mime = mime
        .or_else(|| file.content_type().map(str::to_string))
        .unwrap_or_default();
    let info = UploadInfo {
        name: &name,
        mime: &mime,
        caption: caption.as_deref().unwrap_or_default(),
    };
    let reader = StreamReader::new(file.map_err(std::io::Error::other));
    let upload =
        attachments::store_upload(pool, state.vault.as_deref(), &circle_id, info, reader, &state.limits)
            .await
            .map_err(upload_error)?;

    // Send only if the form is complete: text after the file would otherwise be silently lost
    let end = match multipart.next_field().await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(bad_request("the file must be the last form field")),
        Err(e) => Err(multipart_error(e)),
    };
    if let Err(e) = end {
        attachments::discard_upload(pool, upload.local_id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        return Err(e);
    }

    let (_, message) = state
        .circle_engine
        .lock()
        .await
        .send_attachment(pool, &author_name, upload)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(UploadOutput {
        manifest_envelope_id: message.envelope_id.clone(),
        message,
    })
}

async fn read_text(mut field: Field<'_>) -> Result<String, HttpError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = field.chunk().await.map_err(multipart_error)? {
        if bytes.len() + chunk.len() > MAX_TEXT_FIELD_BYTES {
            return Err(bad_request("form field is too long"));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| bad_request("form field is not UTF-8"))
}

fn bad_request(reason: &str) -> HttpError {
    (StatusCode::BAD_REQUEST, reason.to_string())
}

/// 413 if the body passed its limit, 400 if it was malformed or cut short.
fn multipart_error(e: MultipartError) -> HttpError {
    multipart_error_ref(&e)
}

fn multipart_error_ref(e: &MultipartError) -> HttpError {
    match e.status() {
        StatusCode::PAYLOAD_TOO_LARGE => {
            (StatusCode::PAYLOAD_TOO_LARGE, "the request is larger than the upload limit".into())
        }
        status => (status, e.body_text()),
    }
}

fn upload_error(e: UploadError) -> HttpError {
    let status = match &e {
        UploadError::BadInput(_) => StatusCode::BAD_REQUEST,
        UploadError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        UploadError::StorageFull(_) => StatusCode::INSUFFICIENT_STORAGE,
        UploadError::Read(io) => {
            match io.get_ref().and_then(|inner| inner.downcast_ref::<MultipartError>()) {
                Some(inner) => return multipart_error_ref(inner),
                None => StatusCode::BAD_REQUEST,
            }
        }
        UploadError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, e.to_string())
}

// --- Download ---

#[derive(Serialize)]
struct DownloadOutput {
    state: TransferState,
}

/// Queue a download. Chunks start to move on the transfer worker's next round, not at once: like
/// messages, so that the network does not show when somebody clicked.
async fn download_attachment(
    State(state): State<UploadState>,
    Path((circle_id, manifest_envelope_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<DownloadOutput>), HttpError> {
    let internal = |e| (StatusCode::INTERNAL_SERVER_ERROR, e);
    let vault = state.vault.as_deref();
    let att = attachments::get_attachment(&state.pool, vault, &circle_id, &manifest_envelope_id)
        .await
        .map_err(internal)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, DownloadError::NotFound.to_string()))?;
    attachments::reserve_download(&state.pool, &att, &state.limits).await.map_err(|e| {
        let status = match e {
            DownloadError::NotFound => StatusCode::NOT_FOUND,
            DownloadError::AlreadyOpen => StatusCode::CONFLICT,
            DownloadError::StorageFull(_) => StatusCode::INSUFFICIENT_STORAGE,
            DownloadError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, e.to_string())
    })?;
    Ok((StatusCode::ACCEPTED, Json(DownloadOutput { state: TransferState::Queued })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachments::tests::{sample_file, sample_manifest};
    use crate::attachments::{get_attachment, read_plain_chunk, verify_file, Purpose};
    use crate::transfer::{TransferConfig, Transfers};
    use axum::body::{to_bytes, Body};
    use axum::http::Method;
    use ed25519_dalek::SigningKey;
    use std::future::IntoFuture;
    use sqlx::sqlite::SqlitePoolOptions;
    use tokio::io::AsyncWriteExt;
    use tower::ServiceExt;

    const BOUNDARY: &str = "hearth-test-boundary";
    const KIB: usize = 1024;

    struct Node {
        state: UploadState,
        circle_id: String,
    }

    impl Node {
        async fn new(limits: AttachmentLimits) -> Self {
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect("sqlite::memory:")
                .await
                .unwrap();
            crate::init_db(&pool).await.unwrap();
            let vault = Arc::new(crate::vault::test_vault(Some("passphrase")));
            let mut engine = CircleEngine::new(
                format!("{}.onion", "a".repeat(56)),
                SigningKey::from_bytes(&[7; 32]),
                None,
                Some(vault.clone()),
            )
            .unwrap();
            let circle_id = engine.create_circle(&pool, "Files", "Alice").await.unwrap().circle_id;
            let circle_engine = Arc::new(Mutex::new(engine));
            Self { state: UploadState { pool, vault: Some(vault), circle_engine, limits }, circle_id }
        }

        fn uri(&self) -> String {
            format!("/circles/{}/attachments", self.circle_id)
        }

        /// A request that passes the guard. Tests then change its headers.
        fn request(&self, body: impl Into<Body>) -> Request {
            Request::builder()
                .method(Method::POST)
                .uri(self.uri())
                .header(header::HOST, "127.0.0.1:3000")
                .header(header::ORIGIN, "http://127.0.0.1:3000")
                .header(REQUEST_HEADER, "1")
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={BOUNDARY}"))
                .body(body.into())
                .unwrap()
        }

        async fn send(&self, req: Request) -> (StatusCode, String) {
            send(router(self.state.clone()), req).await
        }

        async fn post(&self, body: Vec<u8>) -> (StatusCode, String) {
            self.send(self.request(body)).await
        }

        async fn count(&self, table: &str) -> i64 {
            sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
                .fetch_one(&self.state.pool)
                .await
                .unwrap()
        }

        async fn assert_nothing_stored(&self, context: &str) {
            for table in ["circle_attachments", "circle_attachment_chunks", "circle_messages"] {
                assert_eq!(self.count(table).await, 0, "{table}: {context}");
            }
        }
    }

    async fn send(router: Router, req: Request) -> (StatusCode, String) {
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    fn part(disposition: &str, data: &[u8]) -> Vec<u8> {
        let head = format!("--{BOUNDARY}\r\nContent-Disposition: form-data; {disposition}\r\n\r\n");
        [head.as_bytes(), data, b"\r\n"].concat()
    }

    fn text(name: &str, value: &str) -> Vec<u8> {
        part(&format!("name=\"{name}\""), value.as_bytes())
    }

    fn file(data: &[u8]) -> Vec<u8> {
        part("name=\"file\"; filename=\"../tour.mp4\"\r\nContent-Type: video/mp4", data)
    }

    fn form(parts: &[Vec<u8>]) -> Vec<u8> {
        [parts.concat(), format!("--{BOUNDARY}--\r\n").into_bytes()].concat()
    }

    fn upload_form(data: &[u8]) -> Vec<u8> {
        form(&[text("author_name", "Alice"), file(data)])
    }

    #[tokio::test]
    async fn upload_stores_the_file_and_sends_its_manifest() {
        let node = Node::new(AttachmentLimits::default()).await;
        let UploadState { pool, vault, .. } = &node.state;
        // Over the 2 MB limit that other UI routes have
        let data = sample_file(3 * KIB * KIB + 5);
        let body = form(&[text("author_name", "Alice"), text("caption", "Our garden"), file(&data)]);
        let (status, body) = node.post(body).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = json["manifest_envelope_id"].as_str().unwrap();
        assert_eq!(json["message"]["envelope_id"], id);
        assert_eq!(json["message"]["author_name"], "Alice");
        assert!(json["message"]["content"].as_str().unwrap().contains("tour.mp4 (3.0 MB)"));

        let att = get_attachment(pool, vault.as_deref(), &node.circle_id, id).await.unwrap().unwrap();
        assert_eq!((att.state, att.purpose), (TransferState::Ready, Purpose::Own));
        assert_eq!((att.manifest.name.as_str(), att.manifest.mime.as_str()), ("tour.mp4", "video/mp4"));
        assert_eq!(att.manifest.caption.as_deref(), Some("Our garden"));
        assert!(!body.contains(&att.manifest.file_key), "the response reveals the file key");
        verify_file(pool, vault.as_deref(), &att).await.unwrap();
        let first = read_plain_chunk(pool, vault.as_deref(), &att, 0).await.unwrap();
        assert!(first == data[..first.len()]);

        let messages = node.state.circle_engine.lock().await.list_messages(pool, &node.circle_id).await.unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].envelope_id, id);
        let sent: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM circle_envelopes WHERE envelope_id = ?")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(sent, 1);
    }

    #[tokio::test]
    async fn explicit_mime_field_overrides_the_file_part() {
        let node = Node::new(AttachmentLimits::default()).await;
        let body = form(&[text("mime", "audio/ogg"), text("author_name", "Alice"), file(b"x")]);
        let (status, body) = node.post(body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = json["manifest_envelope_id"].as_str().unwrap();
        let UploadState { pool, vault, .. } = &node.state;
        let att = get_attachment(pool, vault.as_deref(), &node.circle_id, id).await.unwrap().unwrap();
        assert_eq!(att.manifest.mime, "audio/ogg");
    }

    #[tokio::test]
    async fn requests_from_other_sites_are_forbidden() {
        let node = Node::new(AttachmentLimits::default()).await;
        let changed = |name: &'static str, values: &[&str]| {
            let mut req = node.request(upload_form(b"data"));
            req.headers_mut().remove(name);
            for value in values {
                req.headers_mut().append(name, value.parse().unwrap());
            }
            req
        };
        for (name, values) in [
            (REQUEST_HEADER, &[][..]),
            (REQUEST_HEADER, &["0"]),
            ("origin", &["https://evil.example"]),
            ("origin", &["null"]),
            ("origin", &[""]),
            ("origin", &["https://127.0.0.1:3000"]),
            ("origin", &["http://127.0.0.1:8080"]),
            ("origin", &["http://localhost:3000.evil.example"]),
            ("origin", &["http://localhost:3000", "https://evil.example"]),
            ("host", &[]),
            ("host", &["evil.example:3000"]),
            ("host", &["127.0.0.1"]),
            ("host", &["127.0.0.1:3000", "evil.example"]),
        ] {
            let (status, body) = node.send(changed(name, values)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{name} {values:?}: {body}");
        }
        node.assert_nothing_stored("forbidden").await;

        for (name, values) in [
            ("origin", &[][..]),
            ("origin", &["http://localhost:3000"]),
            ("host", &["localhost:3000"]),
        ] {
            let (status, body) = node.send(changed(name, values)).await;
            assert_eq!(status, StatusCode::OK, "{name} {values:?}: {body}");
        }
    }

    #[tokio::test]
    async fn oversize_uploads_are_rejected_and_leave_nothing() {
        let max = 600 * KIB;
        let limits = AttachmentLimits { max_file_bytes: max as u64, ..Default::default() };
        let node = Node::new(limits).await;

        // One byte over fits in the body limit, so the byte count has to catch it
        let (status, body) = node.post(upload_form(&sample_file(max + 1))).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert!(body.contains("600.0 KB limit"), "{body}");

        // Past the body limit, with no Content-Length to give it away. In one piece it fails before
        // the file field is found, and in small pieces while the file is being stored.
        let big = upload_form(&sample_file(max + 200 * KIB));
        let pieces: Vec<_> = big.chunks(16 * KIB).map(|c| Ok::<_, std::io::Error>(c.to_vec())).collect();
        for body in [Body::from(big.clone()), Body::from_stream(futures::stream::iter(pieces))] {
            let (status, body) = node.send(node.request(body)).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
            assert!(body.contains("larger than"), "{body}");
        }

        // A declared length is refused before the body is read
        let mut req = node.request(Body::from_stream(futures::stream::pending::<Result<Vec<u8>, std::io::Error>>()));
        req.headers_mut().insert(header::CONTENT_LENGTH, (10 * max).into());
        let (status, body) = node.send(req).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        node.assert_nothing_stored("oversize").await;

        let (status, body) = node.post(upload_form(&sample_file(max))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[test]
    fn default_body_limit_is_100_mib_plus_framing() {
        let limits = AttachmentLimits::default();
        assert_eq!(limits.max_file_size() + BODY_OVERHEAD_BYTES, 100 * 1024 * 1024 + 64 * 1024);
    }

    #[tokio::test]
    async fn full_circle_returns_insufficient_storage() {
        // Room for one small chunk
        let limits = AttachmentLimits { circle_cap_bytes: 100 * KIB as u64, ..Default::default() };
        let node = Node::new(limits).await;
        assert_eq!(node.post(upload_form(b"first")).await.0, StatusCode::OK);
        let (status, body) = node.post(upload_form(b"second")).await;
        assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{body}");
        assert_eq!(node.count("circle_attachments").await, 1);
        assert_eq!(node.count("circle_messages").await, 1);
    }

    #[tokio::test]
    async fn bad_forms_are_rejected_and_leave_nothing() {
        let node = Node::new(AttachmentLimits::default()).await;
        let author = || text("author_name", "Alice");
        let cut_short = upload_form(&sample_file(600 * KIB));
        for (context, body) in [
            ("no file", form(&[author()])),
            ("empty file", form(&[author(), file(b"")])),
            ("no author", form(&[file(b"data")])),
            ("blank author", form(&[text("author_name", " "), file(b"data")])),
            ("author after file", form(&[file(b"data"), author()])),
            ("caption after file", form(&[author(), file(b"data"), text("caption", "late")])),
            ("two files", form(&[author(), file(b"data"), file(b"data")])),
            ("unknown field", form(&[author(), text("shareable", "1"), file(b"data")])),
            ("repeated field", form(&[author(), author(), file(b"data")])),
            ("long caption", form(&[author(), text("caption", &"x".repeat(2001)), file(b"data")])),
            ("long field", form(&[text("author_name", &"x".repeat(9 * KIB)), file(b"data")])),
            ("not UTF-8", form(&[part("name=\"author_name\"", b"\xFF"), file(b"data")])),
            ("no final boundary", cut_short[..cut_short.len() - 10].to_vec()),
        ] {
            let (status, body) = node.post(body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{context}: {body}");
            node.assert_nothing_stored(context).await;
        }

        let mut json = node.request("{}");
        json.headers_mut().insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        assert_eq!(node.send(json).await.0, StatusCode::BAD_REQUEST);

        let mut unknown = node.request(upload_form(b"data"));
        *unknown.uri_mut() = "/circles/00/attachments".parse().unwrap();
        assert_eq!(node.send(unknown).await.0, StatusCode::NOT_FOUND);
        node.assert_nothing_stored("unknown circle").await;
    }

    /// Over a real socket, because the handler is dropped only when a connection closes.
    #[tokio::test]
    async fn disconnecting_midway_deletes_the_partial_upload() {
        let node = Node::new(AttachmentLimits::default()).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(axum::serve(listener, router::<()>(node.state.clone())).into_future());

        let body = upload_form(&sample_file(3 * KIB * KIB));
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nX-Hearth-Request: 1\r\n\
             Content-Type: multipart/form-data; boundary={BOUNDARY}\r\nContent-Length: {}\r\n\r\n",
            node.uri(),
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body[..body.len() / 2]).await.unwrap();

        let wait_until = |stored: bool| {
            let node = &node;
            async move {
                while (node.count("circle_attachment_chunks").await > 0) != stored {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }
        };
        let deadline = std::time::Duration::from_secs(20);
        tokio::time::timeout(deadline, wait_until(true)).await.expect("no chunk was stored");
        drop(stream);
        tokio::time::timeout(deadline, wait_until(false)).await.expect("chunks were left behind");
        node.assert_nothing_stored("disconnected").await;
        server.abort();
    }

    #[tokio::test]
    async fn download_route_queues_once_and_has_the_same_guard() {
        // Room for one small chunk
        let limits = AttachmentLimits { circle_cap_bytes: 100 * KIB as u64, ..Default::default() };
        let node = Node::new(limits).await;
        let UploadState { pool, .. } = &node.state;
        for id in ["first", "second"] {
            attachments::store_received_manifest(pool, None, &node.circle_id, id, "bob", &sample_manifest())
                .await
                .unwrap();
        }
        let request = |id: &str| {
            let mut req = node.request("");
            *req.uri_mut() = format!("{}/{id}/download", node.uri()).parse().unwrap();
            req
        };

        for (name, value) in [(REQUEST_HEADER, "0"), ("origin", "null"), ("host", "evil.example")] {
            let mut req = request("first");
            req.headers_mut().insert(name, value.parse().unwrap());
            assert_eq!(node.send(req).await.0, StatusCode::FORBIDDEN, "{name}");
        }
        assert_eq!(node.send(request("unknown")).await.0, StatusCode::NOT_FOUND);
        let att = get_attachment(pool, None, &node.circle_id, "first").await.unwrap().unwrap();
        assert_eq!(att.state, TransferState::Remote);

        let (status, body) = node.send(request("first")).await;
        assert_eq!((status, body.as_str()), (StatusCode::ACCEPTED, r#"{"state":"queued"}"#));
        let att = get_attachment(pool, None, &node.circle_id, "first").await.unwrap().unwrap();
        assert_eq!((att.state, att.purpose), (TransferState::Queued, Purpose::Wanted));
        assert_eq!(node.send(request("first")).await.0, StatusCode::CONFLICT);
        assert_eq!(node.send(request("second")).await.0, StatusCode::INSUFFICIENT_STORAGE);
    }

    #[tokio::test]
    async fn p2p_router_has_no_upload_route() {
        let node = Node::new(AttachmentLimits::default()).await;
        let UploadState { pool, vault, circle_engine, .. } = node.state.clone();
        let config = TransferConfig::from_env(std::time::Duration::ZERO);
        let transfers = Transfers::new(pool.clone(), vault, circle_engine.clone(), config);
        let p2p = crate::p2p_router(crate::P2pState { pool, circle_engine }, transfers);
        let (status, _) = send(p2p.clone(), node.request(upload_form(b"data"))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let mut download = node.request("");
        *download.uri_mut() = format!("{}/x/download", node.uri()).parse().unwrap();
        assert_eq!(send(p2p.clone(), download).await.0, StatusCode::NOT_FOUND);
        node.assert_nothing_stored("p2p").await;

        // The router under test is the real one: its own routes answer
        let mut sync = node.request("{}");
        *sync.uri_mut() = "/api/v1/circle/sync".parse().unwrap();
        assert_ne!(send(p2p, sync).await.0, StatusCode::NOT_FOUND);
    }
}
