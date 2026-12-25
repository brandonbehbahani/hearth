//! Size-capped HTTP requests to other nodes, over Tor or the local network.
//!
//! A peer controls every byte of its response, so nothing here reads without a limit or waits
//! without a deadline.

#[cfg(test)]
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arti_client::TorClient;
use futures::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tor_rtcompat::PreferredRuntime;

use crate::lan::{derive_lan_sender_tag, LanPeerCache};

/// Most bytes read before the end of the response headers.
const MAX_RESPONSE_HEAD_BYTES: usize = 16 * 1024;
const LAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A Circle member as named in their MLS credential.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerAddr {
    pub peer_id: String,
    pub onion_address: String,
}

pub struct PeerRequest {
    pub path: &'static str,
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
        request: PeerRequest,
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

    async fn post_lan(&self, peer: &PeerAddr, request: &PeerRequest) -> Option<PeerResponse> {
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

    async fn post_any(&self, peer: &PeerAddr, request: &PeerRequest) -> Result<PeerResponse, String> {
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
        request: PeerRequest,
    ) -> BoxFuture<'a, Result<PeerResponse, String>> {
        Box::pin(async move {
            tokio::time::timeout(request.timeout, self.post_any(peer, &request))
                .await
                .map_err(|_| "peer request timed out".to_string())?
        })
    }
}

/// Send one HTTP request over an open stream and read the response. The response must declare its
/// length; one above `max_response_bytes` is refused before any memory is set aside for it.
/// The caller applies `request.timeout`.
pub async fn post_capped<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host: &str,
    request: &PeerRequest,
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
    let have = body.len();
    body.resize(len, 0);
    stream.read_exact(&mut body[have..]).await.map_err(read_error)?;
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
pub async fn post_tcp(addr: SocketAddr, request: &PeerRequest) -> Result<PeerResponse, String> {
    let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    post_capped(stream, &addr.to_string(), request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(max_response_bytes: usize) -> PeerRequest {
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
}
