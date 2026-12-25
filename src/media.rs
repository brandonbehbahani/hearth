//! Serving attachments to the local page, with HTTP Range so that media can seek.
//! Design: `docs/design/media-sharing.md` section 10.
//!
//! Files come from other people, and the page's origin can read every Circle and send messages.
//! So the served type depends only on the file's own first bytes, only types that cannot run
//! script are shown inline, and everything else is a download.

use std::ops::Range;

use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use futures::Stream;
use serde::Deserialize;

use crate::attachments::{self, sanitize_filename, Purpose, StoredAttachment, TransferState};
use crate::upload::{find_attachment, internal, HttpError, UploadState};

/// For files that are not shown inline.
const DOWNLOAD_TYPE: &str = "application/octet-stream";
const CONTENT_CSP: &str = "default-src 'none'; sandbox";

#[derive(Deserialize)]
pub struct ContentQuery {
    /// `1` saves the file even if it could be shown inline.
    download: Option<String>,
}

/// `GET` or `HEAD` a file this node has all of.
pub async fn attachment_content(
    State(state): State<UploadState>,
    Path((circle_id, manifest_envelope_id)): Path<(String, String)>,
    Query(query): Query<ContentQuery>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    let att = find_attachment(&state, &circle_id, &manifest_envelope_id).await?;
    // `ready` means the whole file matched its hash. Relay chunks are not the user's download.
    if att.state != TransferState::Ready
        || att.purpose == Purpose::Relay
        || !attachments::missing_chunks(&state.pool, &att).await.map_err(internal)?.is_empty()
    {
        return Err((StatusCode::CONFLICT, "this attachment is not on this device".into()));
    }

    let size = att.manifest.size;
    let range = if method == Method::GET { requested_range(&headers, size) } else { RangeRequest::Whole };
    let (status, range) = match range {
        RangeRequest::Whole => (StatusCode::OK, 0..size),
        RangeRequest::Part(range) => (StatusCode::PARTIAL_CONTENT, range),
        RangeRequest::Unsatisfiable => {
            let headers = [
                (header::CONTENT_RANGE, format!("bytes */{size}")),
                (header::ACCEPT_RANGES, "bytes".into()),
                (header::CACHE_CONTROL, "no-store".into()),
            ];
            return Ok((StatusCode::RANGE_NOT_SATISFIABLE, headers).into_response());
        }
    };

    let head = attachments::read_plain_chunk(&state.pool, state.vault.as_deref(), &att, 0)
        .await
        .map_err(internal)?;
    let inline_type = sniff_media_type(&head);
    drop(head);
    let inline = inline_type.is_some() && query.download.as_deref() != Some("1");

    let mut response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, inline_type.unwrap_or(DOWNLOAD_TYPE))
        .header(header::CONTENT_DISPOSITION, content_disposition(inline, &att.manifest.name)?)
        .header(header::CONTENT_LENGTH, range.end - range.start)
        .header(header::ACCEPT_RANGES, "bytes")
        // Otherwise the browser may write the decrypted file to its disk cache
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, CONTENT_CSP)
        .header("cross-origin-resource-policy", "same-origin");
    if status == StatusCode::PARTIAL_CONTENT {
        let value = format!("bytes {}-{}/{size}", range.start, range.end - 1);
        response = response.header(header::CONTENT_RANGE, value);
    }
    response
        .body(Body::from_stream(stream_range(state, att, range)))
        .map_err(|e| internal(format!("build attachment response failed: {e}")))
}

/// The bytes of `range`, read and decrypted one chunk at a time as the client takes them. A chunk
/// that cannot be read, such as one just deleted, ends the response early with an error.
fn stream_range(
    state: UploadState,
    att: StoredAttachment,
    range: Range<u64>,
) -> impl Stream<Item = std::io::Result<Bytes>> {
    futures::stream::try_unfold((state, att, range), |(state, att, range)| async move {
        if range.is_empty() {
            return Ok(None);
        }
        let chunk_size = u64::from(att.manifest.chunk_size);
        let index = range.start / chunk_size;
        let plain =
            attachments::read_plain_chunk(&state.pool, state.vault.as_deref(), &att, index as u32)
                .await
                .map_err(std::io::Error::other)?;
        let chunk_start = index * chunk_size;
        let chunk_end = range.end.min(chunk_start + plain.len() as u64);
        let within = (range.start - chunk_start) as usize..(chunk_end - chunk_start) as usize;
        Ok(Some((Bytes::from(plain).slice(within), (state, att, chunk_end..range.end))))
    })
}

// --- Range ---

#[derive(Debug, PartialEq, Eq)]
enum RangeRequest {
    /// No usable `Range`: send everything, which HTTP permits.
    Whole,
    /// Never empty, and within the file.
    Part(Range<u64>),
    Unsatisfiable,
}

fn requested_range(headers: &HeaderMap, size: u64) -> RangeRequest {
    // Responses carry no validator, so an `If-Range` cannot match
    if headers.contains_key(header::IF_RANGE) {
        return RangeRequest::Whole;
    }
    let mut values = headers.get_all(header::RANGE).iter();
    match (values.next().map(HeaderValue::to_str), values.next()) {
        (Some(Ok(value)), None) => parse_range(value, size),
        _ => RangeRequest::Whole,
    }
}

/// Parse `bytes=a-b`, `bytes=a-`, or `bytes=-n` for a file of `size` bytes, which is never 0.
fn parse_range(value: &str, size: u64) -> RangeRequest {
    // A number too large for u64 is still a number, past the end of any file
    let number = |s: &str| {
        s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse::<u64>().unwrap_or(u64::MAX))
    };
    let parsed = value
        .split_once('=')
        .filter(|(unit, _)| unit.eq_ignore_ascii_case("bytes"))
        .and_then(|(_, spec)| spec.split_once('-'));
    let range = match parsed {
        Some(("", "")) | None => return RangeRequest::Whole,
        Some(("", suffix)) => number(suffix).map(|n| size - n.min(size)..size),
        Some((first, "")) => number(first).map(|first| first..size),
        Some((first, last)) => match (number(first), number(last)) {
            (Some(first), Some(last)) if first <= last => {
                Some(first..last.saturating_add(1).min(size))
            }
            _ => None,
        },
    };
    match range {
        None => RangeRequest::Whole,
        Some(range) if range.start >= size => RangeRequest::Unsatisfiable,
        Some(range) => RangeRequest::Part(range),
    }
}

// --- Content type ---

/// Major brands of MP4 files. HEIC, AVIF, and QuickTime also start with `ftyp`.
const MP4_VIDEO_BRANDS: [&[u8; 4]; 17] = [
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"iso7", b"iso8", b"iso9", b"mp41",
    b"mp42", b"avc1", b"dash", b"mmp4", b"MSNV", b"M4V ", b"M4VH",
];
const MP4_AUDIO_BRANDS: [&[u8; 4]; 2] = [b"M4A ", b"M4B "];

/// The media type to show a file as, from its first bytes, or `None` if it may only be downloaded.
fn sniff_media_type(head: &[u8]) -> Option<&'static str> {
    if let Some(brand) = head.get(8..12).filter(|_| &head[4..8] == b"ftyp") {
        return if MP4_VIDEO_BRANDS.iter().any(|b| *b == brand) {
            Some("video/mp4")
        } else if MP4_AUDIO_BRANDS.iter().any(|b| *b == brand) {
            Some("audio/mp4")
        } else {
            None
        };
    }
    if head.starts_with(b"RIFF") {
        return match head.get(8..12) {
            Some(b"WAVE") => Some("audio/wav"),
            Some(b"WEBP") => Some("image/webp"),
            _ => None,
        };
    }
    for (signature, media_type) in [
        (&b"\x89PNG\r\n\x1A\n"[..], "image/png"),
        (b"\xFF\xD8\xFF", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"OggS", "audio/ogg"),
        (b"ID3", "audio/mpeg"),
    ] {
        if head.starts_with(signature) {
            return Some(media_type);
        }
    }
    if ebml_doc_type(head) == Some(b"webm") {
        return Some("video/webm");
    }
    let next_frame = mp3_frame_len(head).and_then(|len| head.get(len..));
    next_frame.and_then(mp3_frame_len).map(|_| "audio/mpeg")
}

/// The DocType in the EBML header of a Matroska or WebM file.
fn ebml_doc_type(head: &[u8]) -> Option<&[u8]> {
    let (len, body) = ebml_size(head.strip_prefix(b"\x1A\x45\xDF\xA3")?)?;
    let mut rest = &body[..len.min(body.len())];
    loop {
        let id_len = rest.first()?.leading_zeros() as usize + 1;
        let id = rest.get(..id_len)?;
        let (len, body) = ebml_size(&rest[id_len..])?;
        let value = body.get(..len)?;
        if id == b"\x42\x82" {
            let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
            return Some(&value[..end]);
        }
        rest = &body[len..];
    }
}

/// An EBML element's size, and what follows it. The leading zero bits give the field's length.
fn ebml_size(data: &[u8]) -> Option<(usize, &[u8])> {
    let first = *data.first()?;
    let len = first.leading_zeros() as usize + 1;
    if len > 8 {
        return None;
    }
    let (field, rest) = data.split_at_checked(len)?;
    let marker = 0x80u64 << (7 * (len - 1));
    let value = field.iter().fold(0u64, |acc, &b| acc << 8 | u64::from(b)) ^ marker;
    Some((usize::try_from(value).ok()?, rest))
}

/// The length of the MPEG Layer III frame whose header `data` starts with.
fn mp3_frame_len(data: &[u8]) -> Option<usize> {
    const V1_KBPS: [usize; 14] = [32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
    const V2_KBPS: [usize; 14] = [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let header = data.first_chunk::<4>()?;
    // 11 sync bits, then the version, then 01 for Layer III
    if header[0] != 0xFF || header[1] & 0xE6 != 0xE2 {
        return None;
    }
    let (kbps, samples_div_8, rate_divisor) = match header[1] >> 3 & 3 {
        3 => (V1_KBPS, 144, 1),
        2 => (V2_KBPS, 72, 2),
        0 => (V2_KBPS, 72, 4),
        _ => return None,
    };
    let kbps = kbps.get((header[2] >> 4).checked_sub(1)? as usize)?;
    let rate = [44_100, 48_000, 32_000].get(usize::from(header[2] >> 2 & 3))? / rate_divisor;
    let padding = usize::from(header[2] >> 1 & 1);
    Some(samples_div_8 * kbps * 1000 / rate + padding)
}

// --- Filename ---

/// `filename` is an ASCII approximation for old clients; `filename*` has the real name.
fn content_disposition(inline: bool, name: &str) -> Result<HeaderValue, HttpError> {
    // Names are sanitized when stored. Doing it again costs nothing and covers any that were not.
    let name = sanitize_filename(name);
    let fallback: String = name
        .chars()
        .map(|c| if matches!(c, ' '..='~') && !matches!(c, '"' | '\\' | '%') { c } else { '_' })
        .collect();
    let encoded: String = name
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();
    let kind = if inline { "inline" } else { "attachment" };
    HeaderValue::from_str(&format!("{kind}; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"))
        .map_err(|e| internal(format!("invalid attachment name: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachments::tests::{info, sample_file, sample_manifest};
    use crate::attachments::{AttachmentLimits, UploadInfo};
    use crate::upload::tests::Node;
    use axum::body::to_bytes;
    use axum::extract::Request;
    use axum::middleware;
    use axum::Router;
    use futures::StreamExt;
    use tower::ServiceExt;

    const CHUNK: usize = 512 * 1024;

    impl Node {
        /// Upload and send a file; returns its manifest envelope ID.
        pub(crate) async fn send_file(&self, info: UploadInfo<'_>, data: &[u8]) -> String {
            let UploadState { pool, vault, circle_engine, limits } = &self.state;
            let vault = vault.as_deref();
            let upload = attachments::store_upload(pool, vault, &self.circle_id, info, data, limits)
                .await
                .unwrap();
            let mut engine = circle_engine.lock().await;
            engine.send_attachment(pool, "Alice", upload).await.unwrap().1.envelope_id
        }

        /// Request `/content` through the header middleware of the real UI router.
        pub(crate) async fn content(&self, method: Method, id: &str, query: &str, range: Option<&str>) -> Response {
            let uri = format!("/circles/{}/attachments/{id}/content{query}", self.circle_id);
            let mut request = Request::builder().method(method).uri(uri);
            if let Some(range) = range {
                request = request.header(header::RANGE, range);
            }
            self.ui().oneshot(request.body(Body::empty()).unwrap()).await.unwrap()
        }

        fn ui(&self) -> Router {
            crate::upload::router(self.state.clone())
                .layer(middleware::from_fn(crate::security_headers))
        }
    }

    fn header<'a>(response: &'a Response, name: &str) -> &'a str {
        response.headers().get(name).map_or("", |v| v.to_str().unwrap())
    }

    async fn body(response: Response) -> Bytes {
        to_bytes(response.into_body(), usize::MAX).await.unwrap()
    }

    #[test]
    fn range_header_forms() {
        use RangeRequest::*;
        for (value, expected) in [
            ("bytes=0-0", Part(0..1)),
            ("bytes=0-99", Part(0..100)),
            ("bytes=10-19", Part(10..20)),
            ("Bytes=10-19", Part(10..20)),
            ("bytes=10-1000", Part(10..100)),
            ("bytes=10-99999999999999999999999", Part(10..100)),
            ("bytes=0-18446744073709551615", Part(0..100)),
            ("bytes=99-", Part(99..100)),
            ("bytes=0-", Part(0..100)),
            ("bytes=-1", Part(99..100)),
            ("bytes=-100", Part(0..100)),
            ("bytes=-1000", Part(0..100)),
            ("bytes=100-", Unsatisfiable),
            ("bytes=100-200", Unsatisfiable),
            ("bytes=99999999999999999999999-", Unsatisfiable),
            ("bytes=-0", Unsatisfiable),
            ("", Whole),
            ("bytes", Whole),
            ("bytes=", Whole),
            ("bytes=-", Whole),
            ("bytes=5", Whole),
            ("bytes=5-4", Whole),
            ("bytes=a-b", Whole),
            ("bytes=+1-2", Whole),
            ("bytes=1-2-3", Whole),
            ("bytes=--5", Whole),
            ("bytes= 1-2", Whole),
            ("bytes=0-1,3-4", Whole),
            ("bytes=0-1,", Whole),
            ("items=0-1", Whole),
        ] {
            assert_eq!(parse_range(value, 100), expected, "{value:?}");
        }

        let mut headers = HeaderMap::new();
        assert_eq!(requested_range(&headers, 100), Whole);
        headers.insert(header::RANGE, "bytes=0-1".parse().unwrap());
        assert_eq!(requested_range(&headers, 100), Part(0..2));
        headers.append(header::RANGE, "bytes=3-4".parse().unwrap());
        assert_eq!(requested_range(&headers, 100), Whole, "repeated header");
        headers.remove(header::RANGE);
        headers.insert(header::RANGE, "bytes=0-1".parse().unwrap());
        headers.insert(header::IF_RANGE, "\"etag\"".parse().unwrap());
        assert_eq!(requested_range(&headers, 100), Whole, "If-Range");
    }

    #[tokio::test]
    async fn ranges_return_exactly_the_requested_bytes() {
        let node = Node::new(AttachmentLimits::default()).await;
        // Two full chunks and a short last one
        let data = sample_file(2 * CHUNK + 1000);
        let size = data.len();
        let id = node.send_file(info("tour.mp4"), &data).await;

        for range in [None, Some("bytes=5-4"), Some("bytes=0-1,5-6"), Some("lines=1-2")] {
            let response = node.content(Method::GET, &id, "", range).await;
            assert_eq!(response.status(), StatusCode::OK, "{range:?}");
            assert_eq!(header(&response, "accept-ranges"), "bytes");
            assert_eq!(header(&response, "content-length"), size.to_string());
            assert_eq!(header(&response, "content-range"), "");
            assert!(body(response).await == data, "{range:?}");
        }

        for (range, expected) in [
            ("bytes=0-0".to_string(), 0..1),
            ("bytes=100-199".into(), 100..200),
            ("bytes=0-".into(), 0..size),
            // Up to, across, and from a chunk boundary
            (format!("bytes=10-{}", CHUNK - 1), 10..CHUNK),
            (format!("bytes={}-{}", CHUNK - 1, CHUNK), CHUNK - 1..CHUNK + 1),
            (format!("bytes={CHUNK}-{CHUNK}"), CHUNK..CHUNK + 1),
            (format!("bytes={}-{}", CHUNK - 3, 2 * CHUNK + 5), CHUNK - 3..2 * CHUNK + 6),
            // Within the last chunk
            (format!("bytes={}-{}", 2 * CHUNK + 10, 2 * CHUNK + 20), 2 * CHUNK + 10..2 * CHUNK + 21),
            (format!("bytes={}-", size - 1), size - 1..size),
            (format!("bytes=100-{}", size + 500), 100..size),
            ("bytes=-1".into(), size - 1..size),
            ("bytes=-1500".into(), size - 1500..size),
            (format!("bytes=-{}", size + 1), 0..size),
        ] {
            let response = node.content(Method::GET, &id, "", Some(&range)).await;
            assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT, "{range}");
            assert_eq!(
                header(&response, "content-range"),
                format!("bytes {}-{}/{size}", expected.start, expected.end - 1)
            );
            assert_eq!(header(&response, "content-length"), expected.len().to_string());
            assert!(body(response).await == data[expected], "{range}");
        }

        for range in [format!("bytes={size}-"), format!("bytes={}-{}", size + 1, size + 9), "bytes=-0".into()] {
            let response = node.content(Method::GET, &id, "", Some(&range)).await;
            assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
            assert_eq!(header(&response, "content-range"), format!("bytes */{size}"));
            assert!(body(response).await.is_empty());
        }

        // HEAD describes the whole file; HTTP defines Range for GET only
        let response = node.content(Method::HEAD, &id, "", Some("bytes=0-1")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(header(&response, "content-length"), size.to_string());
        assert!(body(response).await.is_empty());
    }

    #[tokio::test]
    async fn chunks_are_read_only_as_the_client_takes_them() {
        let node = Node::new(AttachmentLimits::default()).await;
        let data = sample_file(3 * CHUNK);
        let id = node.send_file(info("tour.mp4"), &data).await;
        let response = node.content(Method::GET, &id, "", Some("bytes=0-")).await;
        let mut stream = response.into_body().into_data_stream();
        assert!(stream.next().await.unwrap().unwrap() == data[..CHUNK]);

        // Had the range been collected up front, deleting the file would not matter
        let att = find_attachment(&node.state, &node.circle_id, &id).await.unwrap();
        attachments::delete_attachment_data(&node.state.pool, att.local_id).await.unwrap();
        assert!(stream.next().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn content_is_refused_until_the_file_is_ready() {
        let node = Node::new(AttachmentLimits::default()).await;
        let UploadState { pool, vault, .. } = &node.state;
        let id = node.send_file(info("tour.mp4"), &sample_file(CHUNK + 1)).await;
        let status = |id: &str| {
            let id = id.to_string();
            let node = &node;
            async move { node.content(Method::GET, &id, "", None).await.status() }
        };
        assert_eq!(status(&id).await, StatusCode::OK);
        assert_eq!(status("unknown").await, StatusCode::NOT_FOUND);

        // Not verified yet, or held for someone else, even with every chunk here
        for (state, purpose) in [
            ("queued", "wanted"), ("downloading", "wanted"), ("paused", "wanted"),
            ("failed", "wanted"), ("unavailable", "wanted"), ("deleted", "none"), ("ready", "relay"),
        ] {
            sqlx::query("UPDATE circle_attachments SET state = ?, purpose = ?")
                .bind(state)
                .bind(purpose)
                .execute(pool)
                .await
                .unwrap();
            assert_eq!(status(&id).await, StatusCode::CONFLICT, "{state} {purpose}");
        }

        // Marked ready, but a chunk is gone
        sqlx::query("UPDATE circle_attachments SET state = 'ready', purpose = 'own'").execute(pool).await.unwrap();
        assert_eq!(status(&id).await, StatusCode::OK);
        sqlx::query("DELETE FROM circle_attachment_chunks WHERE chunk_index = 1").execute(pool).await.unwrap();
        assert_eq!(status(&id).await, StatusCode::CONFLICT);

        attachments::store_received_manifest(pool, vault.as_deref(), &node.circle_id, "remote", "bob", &sample_manifest())
            .await
            .unwrap();
        assert_eq!(status("remote").await, StatusCode::CONFLICT);
    }

    /// An MP3 with two 128 kbit/s, 44.1 kHz frames, 417 bytes each.
    fn mp3_frames() -> Vec<u8> {
        let mut data = vec![0u8; 834];
        for start in [0, 417] {
            data[start..start + 4].copy_from_slice(b"\xFF\xFB\x90\x00");
        }
        data
    }

    #[test]
    fn media_types_come_from_the_first_bytes() {
        let ftyp = |brand: &[u8]| [b"\0\0\0\x18ftyp", brand, b"\0\0\0\0isomiso2"].concat();
        let ebml = |doc_type: &[u8]| {
            // EBMLVersion 1, then DocType
            let body = [&b"\x42\x86\x81\x01\x42\x82"[..], &[0x80 | doc_type.len() as u8], doc_type].concat();
            [&b"\x1A\x45\xDF\xA3"[..], &[0x80 | body.len() as u8], &body, b"\x18\x53\x80\x67"].concat()
        };
        let long_ebml = b"\x1A\x45\xDF\xA3\x01\0\0\0\0\0\0\x07\x42\x82\x84webm";
        let mut one_frame = mp3_frames();
        one_frame[417] = 0;
        for (data, expected) in [
            (ftyp(b"isom"), Some("video/mp4")),
            (ftyp(b"mp42"), Some("video/mp4")),
            (ftyp(b"M4V "), Some("video/mp4")),
            (ftyp(b"M4A "), Some("audio/mp4")),
            (ebml(b"webm"), Some("video/webm")),
            (long_ebml.to_vec(), Some("video/webm")),
            (b"ID3\x04\0\0".to_vec(), Some("audio/mpeg")),
            (mp3_frames(), Some("audio/mpeg")),
            (b"OggS\0\x02".to_vec(), Some("audio/ogg")),
            (b"RIFF\x24\0\0\0WAVEfmt ".to_vec(), Some("audio/wav")),
            (b"\x89PNG\r\n\x1A\n\0\0\0\rIHDR".to_vec(), Some("image/png")),
            (b"\xFF\xD8\xFF\xE0\0\x10JFIF".to_vec(), Some("image/jpeg")),
            (b"RIFF\x24\0\0\0WEBPVP8 ".to_vec(), Some("image/webp")),
            (b"GIF87a\x01\0".to_vec(), Some("image/gif")),
            (b"GIF89a\x01\0".to_vec(), Some("image/gif")),
            // Other formats that share a container or a first byte
            (ftyp(b"heic"), None),
            (ftyp(b"avif"), None),
            (ftyp(b"qt  "), None),
            (ebml(b"matroska"), None),
            (ebml(b"webmx"), None),
            (b"RIFF\x24\0\0\0AVI LIST".to_vec(), None),
            (one_frame, None),
            (b"\xFF\xF1\x50\x80".repeat(300), None), // AAC in ADTS
            (b"\xFF\xFE<\0h\0t\0m\0l\0>\0".to_vec(), None), // UTF-16
            // Types that can carry script, or that the browser would open in a viewer
            (b"<!DOCTYPE html><script>alert(1)</script>".to_vec(), None),
            (b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec(), None),
            (b"%PDF-1.7".to_vec(), None),
            (b"plain text".to_vec(), None),
            // Too short, or cut off
            (Vec::new(), None),
            (b"\0\0\0\x18ftyp".to_vec(), None),
            (b"RIFF".to_vec(), None),
            (b"\x1A\x45\xDF\xA3".to_vec(), None),
            (b"\x1A\x45\xDF\xA3\0".to_vec(), None),
            (b"\x1A\x45\xDF\xA3\x8A\x42\x82\x84we".to_vec(), None),
            (b"\x1A\x45\xDF\xA3\x01\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x42\x86\x01\xFF\xFF\xFF\xFF\xFF\xFF\xFF".to_vec(), None),
        ] {
            assert_eq!(sniff_media_type(&data), expected, "{:?}", String::from_utf8_lossy(&data));
        }
    }

    #[tokio::test]
    async fn sender_claims_never_decide_the_type() {
        let node = Node::new(AttachmentLimits::default()).await;
        let png = b"\x89PNG\r\n\x1A\n rest";
        for (name, claimed, data, served) in [
            ("a.mp4", "video/mp4", &b"<!DOCTYPE html><script>alert(1)</script>"[..], DOWNLOAD_TYPE),
            ("b.mp4", "video/mp4", b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>", DOWNLOAD_TYPE),
            ("c.html", "text/html", b"<h1>hi</h1>", DOWNLOAD_TYPE),
            ("d.pdf", "application/pdf", b"%PDF-1.7", DOWNLOAD_TYPE),
            ("e.html", "text/html", png, "image/png"),
        ] {
            let id = node.send_file(UploadInfo { name, mime: claimed, caption: "" }, data).await;
            // A Range that skips the signature must not change the type
            for range in [None, Some("bytes=3-")] {
                let response = node.content(Method::GET, &id, "", range).await;
                assert_eq!(header(&response, "content-type"), served, "{name}");
                let kind = if served == DOWNLOAD_TYPE { "attachment" } else { "inline" };
                let expected = format!("{kind}; filename=\"{name}\"; filename*=UTF-8''{name}");
                assert_eq!(header(&response, "content-disposition"), expected);
            }
            let saved = node.content(Method::GET, &id, "?download=1", None).await;
            assert!(header(&saved, "content-disposition").starts_with("attachment; "), "{name}");
            assert_eq!(header(&saved, "content-type"), served);
        }
    }

    #[tokio::test]
    async fn content_has_its_own_policy_and_other_routes_keep_theirs() {
        let node = Node::new(AttachmentLimits::default()).await;
        let id = node.send_file(info("a.png"), b"\x89PNG\r\n\x1A\n rest").await;
        for range in [None, Some("bytes=1-2")] {
            let response = node.content(Method::GET, &id, "", range).await;
            assert_eq!(header(&response, "content-security-policy"), "default-src 'none'; sandbox");
            assert_eq!(response.headers().get_all("content-security-policy").iter().count(), 1);
            assert_eq!(header(&response, "x-content-type-options"), "nosniff");
            assert_eq!(header(&response, "cache-control"), "no-store");
            assert_eq!(header(&response, "cross-origin-resource-policy"), "same-origin");
            assert_eq!(header(&response, "referrer-policy"), "no-referrer");
        }

        let list = Request::get(format!("/circles/{}/attachments", node.circle_id)).body(Body::empty()).unwrap();
        for response in [
            node.ui().oneshot(list).await.unwrap(),
            node.content(Method::GET, "unknown", "", None).await,
        ] {
            let csp = header(&response, "content-security-policy");
            for rule in ["default-src 'self'", "script-src 'self'", "media-src 'self'", "frame-ancestors 'none'"] {
                assert!(csp.contains(rule), "{csp}");
            }
            assert_eq!(header(&response, "x-content-type-options"), "nosniff");
        }
    }

    #[test]
    fn filenames_are_safe_in_the_header() {
        for (name, fallback, encoded) in [
            ("garden tour.mp4", "garden tour.mp4", "garden%20tour.mp4"),
            ("a\"b\\c%41;d.txt", "c_41;d.txt", "c%2541%3Bd.txt"),
            ("say \"hi\".txt", "say _hi_.txt", "say%20%22hi%22.txt"),
            ("été.jpg", "_t_.jpg", "%C3%A9t%C3%A9.jpg"),
            ("x\r\nSet-Cookie: a=b.txt", "xSet-Cookie: a=b.txt", "xSet-Cookie%3A%20a%3Db.txt"),
            ("invoice\u{202E}gpj.exe", "invoicegpj.exe", "invoicegpj.exe"),
            ("../../etc/passwd", "passwd", "passwd"),
            ("", "attachment", "attachment"),
        ] {
            let value = content_disposition(false, name).unwrap();
            let expected = format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}");
            assert_eq!(value.to_str().unwrap(), expected, "{name:?}");
        }
    }
}
