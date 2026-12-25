//! Size-capped HTTP requests to other nodes, over Tor or the local network.
//!
//! A peer controls every byte of its response, so nothing here reads without a limit or waits
//! without a deadline.

#[cfg(test)]
use std::net::SocketAddr;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use arti_client::TorClient;
use axum::http::StatusCode;
use futures::future::BoxFuture;
use serde::{de::DeserializeOwned, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tor_rtcompat::PreferredRuntime;

use crate::lan::{derive_lan_sender_tag, LanPeerCache};

/// Most bytes read before the end of the response headers.
const MAX_RESPONSE_HEAD_BYTES: usize = 16 * 1024;
pub const LAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Most bytes accepted in a JSON response (join, text sync, Lantern push and pull).
///
/// This only stops a peer from filling memory; it is not meant to limit history. A sync response
/// holds every envelope the caller lacks, so a new member gets the whole Circle at once, and a
/// response over the cap would fail again on every round. A Lantern pull can reach about 22 MiB:
/// 16 MiB of ciphertext (`lantern::MAX_BYTES_PER_TAG`) in base64, plus metadata.
pub const MAX_JSON_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// For a whole JSON request, including connecting. A first connection to an onion service can take
/// tens of seconds, and requests may carry up to 4 MiB.
pub const JSON_REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

/// A Circle member as named in their MLS credential.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerAddr {
    pub peer_id: String,
    pub onion_address: String,
}

pub struct PeerRequest<'a> {
    pub path: &'a str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub max_response_bytes: usize,
    /// For the whole request, including connecting.
    pub timeout: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PeerResponse {
    pub status: u16,
    /// Read only for status 200; empty otherwise.
    pub body: Vec<u8>,
}

/// How the transfer worker reaches other members. Tests replace it with in-process routers.
pub trait PeerTransport: Send + Sync + 'static {
    /// `Err` means that no usable response arrived.
    fn post<'a>(
        &'a self,
        peer: &'a PeerAddr,
        request: PeerRequest<'a>,
    ) -> BoxFuture<'a, Result<PeerResponse, String>>;
}

/// The local network if the peer was seen there, otherwise Tor.
pub struct NetTransport {
    tor_client: TorClient<PreferredRuntime>,
    lan_cache: Option<Arc<Mutex<LanPeerCache>>>,
}

impl NetTransport {
    /// Uses its own Tor circuits, so that a large file and text sync do not share one.
    /// `lan_cache` is `None` unless LAN sync is on.
    pub fn new(
        tor_client: &TorClient<PreferredRuntime>,
        lan_cache: Option<Arc<Mutex<LanPeerCache>>>,
    ) -> Self {
        Self { tor_client: tor_client.isolated_client(), lan_cache }
    }

    async fn post_lan(&self, peer: &PeerAddr, request: &PeerRequest<'_>) -> Option<PeerResponse> {
        let sender_tag = derive_lan_sender_tag(&peer.peer_id);
        let addr = self.lan_cache.as_ref()?.lock().await.addr_for_sender(&sender_tag)?;
        let stream = tokio::time::timeout(LAN_CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .ok()?
            .ok()?;
        post_capped(stream, &addr.to_string(), request)
            .await
            .ok()
            // Beacons are not authenticated, so a refusal may come from an impostor: ask over Tor
            .filter(|response| response.status == 200)
    }

    async fn post_any(&self, peer: &PeerAddr, request: &PeerRequest<'_>) -> Result<PeerResponse, String> {
        if let Some(response) = self.post_lan(peer, request).await {
            return Ok(response);
        }
        let stream = self
            .tor_client
            .connect((peer.onion_address.as_str(), 80))
            .await
            .map_err(|e| format!("Tor connect failed: {e}"))?;
        post_capped(stream, &peer.onion_address, request).await
    }
}

impl PeerTransport for NetTransport {
    fn post<'a>(
        &'a self,
        peer: &'a PeerAddr,
        request: PeerRequest<'a>,
    ) -> BoxFuture<'a, Result<PeerResponse, String>> {
        Box::pin(async move {
            tokio::time::timeout(request.timeout, self.post_any(peer, &request))
                .await
                .map_err(|_| "peer request timed out".to_string())?
        })
    }
}

/// Send one HTTP request over an open stream and read the response. The response must declare its
/// length; one above `max_response_bytes` is refused without reading the body.
/// The caller applies `request.timeout`.
pub async fn post_capped<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host: &str,
    request: &PeerRequest<'_>,
) -> Result<PeerResponse, String> {
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        request.path,
        request.content_type,
        request.body.len()
    );
    let sent = async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&request.body).await?;
        // A Tor stream holds back the last partial cell until it is flushed
        stream.flush().await
    };
    // A server that refuses early may stop reading before we finish, but still have answered
    let send_error = sent.await.err();

    read_response(&mut stream, request.max_response_bytes)
        .await
        .map_err(|e| match send_error {
            Some(send_error) => format!("write failed: {send_error}"),
            None => e,
        })
}

/// Send `payload` as JSON over the stream that `connect` opens, and parse the JSON response.
/// Any status but 200 is an error that names the status. `timeout` includes connecting.
pub async fn post_json<S, Req, Resp>(
    connect: impl Future<Output = Result<S, String>>,
    host: &str,
    path: &str,
    payload: &Req,
    timeout: Duration,
) -> Result<Resp, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    Req: Serialize,
    Resp: DeserializeOwned,
{
    let request = PeerRequest {
        path,
        content_type: "application/json",
        body: serde_json::to_vec(payload).map_err(|e| e.to_string())?,
        max_response_bytes: MAX_JSON_RESPONSE_BYTES,
        timeout,
    };
    let response = tokio::time::timeout(timeout, async {
        post_capped(connect.await?, host, &request).await
    })
    .await
    .map_err(|_| format!("peer request timed out after {} s", timeout.as_secs()))??;

    if response.status != 200 {
        let status = StatusCode::from_u16(response.status)
            .map_or_else(|_| response.status.to_string(), |status| status.to_string());
        return Err(format!("peer rejected request: HTTP {status}"));
    }
    serde_json::from_slice(&response.body).map_err(|e| format!("invalid JSON from peer: {e}"))
}

async fn read_response(
    stream: &mut (impl AsyncRead + Unpin),
    max_body: usize,
) -> Result<PeerResponse, String> {
    let read_error = |e: std::io::Error| format!("read failed: {e}");

    // Read in blocks until the blank line; whatever follows it is the start of the body
    let mut buf = Vec::with_capacity(1024);
    let head_len = loop {
        let room = MAX_RESPONSE_HEAD_BYTES - buf.len();
        if room == 0 {
            return Err("response headers are too long".into());
        }
        let mut block = [0u8; 1024];
        let n = stream.read(&mut block[..room.min(1024)]).await.map_err(read_error)?;
        if n == 0 {
            return Err("connection closed before the response headers ended".into());
        }
        // Start a little early, in case the blank line spans two blocks
        let from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&block[..n]);
        if let Some(at) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break from + at + 4;
        }
    };
    let (status, content_length) = parse_head(&buf[..head_len])?;
    if status != 200 {
        return Ok(PeerResponse { status, body: Vec::new() });
    }

    let len = content_length.ok_or("response has no Content-Length")?;
    if len > max_body as u64 {
        return Err(format!("response of {len} bytes is over the {max_body} byte limit"));
    }
    let len = len as usize;
    let mut body = buf.split_off(head_len);
    if body.len() > len {
        return Err("response is longer than its Content-Length".into());
    }
    // Memory grows with what arrives, so a peer cannot reserve it just by declaring a length.
    // Reading stops at the declared length: how the peer then closes the stream does not matter.
    let missing = (len - body.len()) as u64;
    stream.take(missing).read_to_end(&mut body).await.map_err(read_error)?;
    if body.len() < len {
        return Err(format!("read failed: closed after {} of {len} bytes", body.len()));
    }
    Ok(PeerResponse { status, body })
}

fn parse_head(head: &[u8]) -> Result<(u16, Option<u64>), String> {
    let head = std::str::from_utf8(head).map_err(|_| "response headers are not text")?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1.1 ").or_else(|| line.strip_prefix("HTTP/1.0 ")))
        .and_then(|rest| rest.get(..3)?.parse().ok())
        .ok_or("malformed HTTP response")?;

    let mut content_length = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or("malformed response header")?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("response has no fixed length".into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            // `parse` alone would accept a leading '+'
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid Content-Length".into());
            }
            let len = value.parse().map_err(|_| "invalid Content-Length")?;
            if content_length.replace(len).is_some() {
                return Err("repeated Content-Length".into());
            }
        }
    }
    Ok((status, content_length))
}

/// Direct request to a known address, for tests with real sockets.
#[cfg(test)]
pub async fn post_tcp(addr: SocketAddr, request: &PeerRequest<'_>) -> Result<PeerResponse, String> {
    let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    post_capped(stream, &addr.to_string(), request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(max_response_bytes: usize) -> PeerRequest<'static> {
        PeerRequest {
            path: "/x",
            content_type: "application/json",
            body: b"{}".to_vec(),
            max_response_bytes,
            timeout: Duration::from_secs(5),
        }
    }

    /// Answer one request with `response`, sent `step` bytes at a time.
    async fn answer(response: &[u8], max: usize, step: usize) -> Result<PeerResponse, String> {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let response = response.to_vec();
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = server.read(&mut buf).await.unwrap();
            for part in response.chunks(step) {
                if server.write_all(part).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            String::from_utf8(buf[..n].to_vec()).unwrap()
        });
        let result = post_capped(client, "h.onion", &request(max)).await;
        let sent = server.await.unwrap();
        assert!(sent.starts_with("POST /x HTTP/1.1\r\nHost: h.onion\r\n"), "{sent}");
        result
    }

    #[tokio::test]
    async fn reads_a_response_however_it_is_split() {
        let ok = b"HTTP/1.1 200 OK\r\ncontent-type: a\r\ncontent-length: 5\r\n\r\n\x00\xFF\r\n!";
        for step in [1, 2, 3, 7, 50, 1000] {
            let response = answer(ok, 5, step).await.unwrap();
            assert_eq!(response, PeerResponse { status: 200, body: b"\x00\xFF\r\n!".to_vec() });
        }
        let refused = answer(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 999999\r\n\r\n", 5, 9).await;
        assert_eq!(refused.unwrap(), PeerResponse { status: 403, body: vec![] });
    }

    #[tokio::test]
    async fn refuses_oversize_unsized_and_malformed_responses() {
        let huge_header = format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "a".repeat(MAX_RESPONSE_HEAD_BYTES));
        for (response, expected) in [
            // One byte over, and a length no memory could hold: neither body is read
            ("HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\n123456", "over the 5 byte limit"),
            ("HTTP/1.1 200 OK\r\ncontent-length: 18446744073709551615\r\n\r\n", "over the 5 byte limit"),
            ("HTTP/1.1 200 OK\r\n\r\n12345", "no Content-Length"),
            ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n", "no fixed length"),
            ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\ncontent-length: 5\r\n\r\n12345", "repeated"),
            ("HTTP/1.1 200 OK\r\ncontent-length: +5\r\n\r\n12345", "invalid Content-Length"),
            ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n123", "read failed"),
            ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n1234567", "longer than"),
            ("SSH-2.0-x\r\n\r\n", "malformed"),
            ("", "closed before"),
            (&huge_header, "headers are too long"),
        ] {
            let err = answer(response.as_bytes(), 5, 4096).await.unwrap_err();
            assert!(err.contains(expected), "{expected}: {err}");
        }
    }

    #[tokio::test]
    async fn endless_headers_stop_at_the_limit() {
        let (client, mut server) = tokio::io::duplex(1024);
        let endless = tokio::spawn(async move {
            let _ = server.write_all(b"HTTP/1.1 200 OK\r\nx: ").await;
            while server.write_all(&[b'a'; 512]).await.is_ok() {}
        });
        let result = post_capped(client, "h", &request(5)).await;
        assert!(result.unwrap_err().contains("headers are too long"));
        endless.await.unwrap();
    }

    /// Accept one connection, read the whole request, and send `response`. Then reset the
    /// connection, or keep it open for as long as the client does.
    async fn tcp_server(response: Vec<u8>, reset: bool) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            while !seen.ends_with(b"\r\n\r\n{\"n\":1}") {
                assert_ne!(stream.read_buf(&mut seen).await.unwrap(), 0);
            }
            stream.write_all(&response).await.unwrap();
            if reset {
                // Deprecated because closing may block, which a zero duration does not
                #[allow(deprecated)]
                stream.set_linger(Some(Duration::ZERO)).unwrap();
            } else {
                let _ = stream.read_buf(&mut seen).await;
            }
        });
        addr
    }

    async fn post_json_to(addr: SocketAddr, timeout: Duration) -> Result<serde_json::Value, String> {
        let connect = async { TcpStream::connect(addr).await.map_err(|e| e.to_string()) };
        post_json(connect, "h", "/x", &serde_json::json!({ "n": 1 }), timeout).await
    }

    fn ok_response(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[tokio::test]
    async fn json_response_is_read_whether_the_peer_resets_or_never_closes() {
        // The long body arrives in parts. A reset drops what is still unsent, so that one is short.
        for (reset, len) in [(true, 100), (false, 300_000)] {
            let text = "x".repeat(len);
            let body = serde_json::json!({ "text": text }).to_string();
            let addr = tcp_server(ok_response(&body), reset).await;
            let value = post_json_to(addr, Duration::from_secs(10)).await.unwrap();
            assert_eq!(value["text"], text.as_str(), "reset: {reset}");
        }

        // Reading to the end of the stream, as the callers once did, fails on such a reset
        let addr = tcp_server(ok_response("{}"), true).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"\r\n\r\n{\"n\":1}").await.unwrap();
        assert!(stream.read_to_end(&mut Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn json_errors_name_the_status_or_the_fault() {
        let over = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", MAX_JSON_RESPONSE_BYTES + 1);
        for (response, expected) in [
            ("HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n", "peer rejected request: HTTP 403 Forbidden"),
            ("HTTP/1.1 413 Payload Too Large\r\n\r\n", "HTTP 413"),
            ("HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nnope", "invalid JSON"),
            ("HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{}", "closed after 2 of 9 bytes"),
            ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "no fixed length"),
            (&over, "byte limit"),
        ] {
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            server.write_all(response.as_bytes()).await.unwrap();
            server.shutdown().await.unwrap();
            let err = post_json::<_, _, serde_json::Value>(
                async { Ok(client) }, "h", "/x", &1, Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            assert!(err.contains(expected), "{expected}: {err}");
        }
    }

    #[tokio::test]
    async fn json_request_times_out_while_connecting_or_waiting() {
        let short = Duration::from_millis(50);
        // Answers with half a body, then keeps the connection open
        let addr = tcp_server(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{".to_vec(), false).await;
        assert!(post_json_to(addr, short).await.unwrap_err().contains("timed out"));

        let never = std::future::pending::<Result<TcpStream, String>>();
        let err = post_json::<_, _, serde_json::Value>(never, "h", "/x", &1, short).await;
        assert!(err.unwrap_err().contains("timed out"));
    }

    /// Like a Tor stream, `BufStream` keeps written bytes until it is flushed.
    #[tokio::test]
    async fn request_is_flushed() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            while !seen.ends_with(b"{}") {
                assert_ne!(server.read_buf(&mut seen).await.unwrap(), 0);
            }
            server.write_all(&ok_response("ok")).await.unwrap();
        });
        let request = request(5);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            post_capped(tokio::io::BufStream::new(client), "h", &request),
        );
        assert_eq!(result.await.expect("request was not flushed").unwrap().body, b"ok");
        server.await.unwrap();
    }
}
