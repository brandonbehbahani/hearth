use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;

/// Local-network administrative multicast group & port for privacy-preserving LAN discovery.
/// Only blinded MLS-exported `circle_tag` hashes are ever broadcast — never plaintext names,
/// `.onion` addresses, or real `circle_id`s.
pub const LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
pub const LAN_MULTICAST_PORT: u16 = 5354;
const LAN_PEER_TTL: Duration = Duration::from_secs(90);

/// Opt-in via `HEARTH_LAN_SYNC=1` (defaults to `false` to preserve Tor-only stealth).
pub fn lan_sync_enabled() -> bool {
    std::env::var("HEARTH_LAN_SYNC")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"))
        .unwrap_or(false)
}

pub fn derive_lan_sender_tag(peer_id: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"hearth-lan-sender-v1\0");
    h.update(peer_id.as_bytes());
    hex::encode(&h.finalize().as_bytes()[..16])
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LanBeacon {
    pub version: u8,
    pub sender_tag: String,
    pub p2p_port: u16,
    pub blinded_circle_tags: Vec<String>,
}

/// In-memory cache mapping blinded `circle_tag` -> discovered LAN `(SocketAddr, last_seen)`.
#[derive(Default)]
pub struct LanPeerCache {
    entries: HashMap<String, HashMap<SocketAddr, Instant>>,
    /// Latest address for each `sender_tag`. Anyone on the network can claim a tag.
    senders: HashMap<String, (SocketAddr, Instant)>,
}

impl LanPeerCache {
    pub fn record_beacon(&mut self, own_sender_tag: &str, src_ip: std::net::IpAddr, beacon: &LanBeacon) {
        if beacon.version != 1 || beacon.sender_tag == own_sender_tag || beacon.p2p_port == 0 {
            return;
        }
        let target = SocketAddr::new(src_ip, beacon.p2p_port);
        let now = Instant::now();
        self.senders.retain(|_, (_, seen)| now.duration_since(*seen) <= LAN_PEER_TTL);
        if beacon.sender_tag.len() == 32 && beacon.sender_tag.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.senders.insert(beacon.sender_tag.clone(), (target, now));
        }
        for tag in &beacon.blinded_circle_tags {
            if tag.len() == 64 && tag.chars().all(|c| c.is_ascii_hexdigit()) {
                self.entries
                    .entry(tag.clone())
                    .or_default()
                    .insert(target, now);
            }
        }
    }

    pub fn peers_for_tag(&mut self, circle_tag: &str) -> Vec<SocketAddr> {
        let now = Instant::now();
        let Some(map) = self.entries.get_mut(circle_tag) else {
            return vec![];
        };
        map.retain(|_, seen| now.duration_since(*seen) <= LAN_PEER_TTL);
        map.keys().copied().collect()
    }

    /// Where the node with this [`derive_lan_sender_tag`] was last seen.
    pub fn addr_for_sender(&self, sender_tag: &str) -> Option<SocketAddr> {
        let (addr, seen) = self.senders.get(sender_tag)?;
        (seen.elapsed() <= LAN_PEER_TTL).then_some(*addr)
    }
}

/// Spawn the LAN UDP multicast listener that discovers local peers advertising matching
/// blinded MLS `circle_tag`s without exposing plaintext metadata.
pub async fn spawn_lan_listener(
    own_sender_tag: String,
    cache: Arc<Mutex<LanPeerCache>>,
) -> Result<(), String> {
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, LAN_MULTICAST_PORT);
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("LAN UDP bind failed on {bind_addr}: {e}"))?;
    socket
        .join_multicast_v4(LAN_MULTICAST_ADDR, Ipv4Addr::UNSPECIFIED)
        .map_err(|e| format!("LAN multicast join failed: {e}"))?;

    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok((n, src)) = socket.recv_from(&mut buf).await {
            if let Ok(beacon) = serde_json::from_slice::<LanBeacon>(&buf[..n]) {
                let mut guard = cache.lock().await;
                guard.record_beacon(&own_sender_tag, src.ip(), &beacon);
            }
        }
    });

    Ok(())
}

/// Broadcast a single privacy-preserving `LanBeacon` over local UDP multicast.
pub async fn broadcast_lan_beacon(beacon: &LanBeacon) -> Result<(), String> {
    let payload = serde_json::to_vec(beacon).map_err(|e| e.to_string())?;
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|e| format!("LAN beacon bind failed: {e}"))?;
    let dest = SocketAddrV4::new(LAN_MULTICAST_ADDR, LAN_MULTICAST_PORT);
    socket
        .send_to(&payload, dest)
        .await
        .map_err(|e| format!("LAN beacon send failed: {e}"))?;
    Ok(())
}

/// Direct local TCP HTTP POST for off-grid LAN Circle sync (all payloads remain
/// Ed25519-signed and hybrid PQ MLS end-to-end encrypted).
pub async fn lan_post_json<Req: Serialize, Resp: serde::de::DeserializeOwned>(
    addr: SocketAddr,
    path: &str,
    payload: &Req,
) -> Result<Resp, String> {
    let body = serde_json::to_string(payload).map_err(|e| e.to_string())?;
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .map_err(|_| "LAN TCP connect timed out".to_string())?
        .map_err(|e| format!("LAN TCP connect failed: {e}"))?;

    let request = format!(
        "POST {path} HTTP/1.1\r\n\
        Host: {addr}\r\n\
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
        .map_err(|e| format!("LAN TCP write failed: {e}"))?;

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .await
        .map_err(|e| format!("LAN TCP read failed: {e}"))?;

    if !response.starts_with("HTTP/1.1 200") && !response.starts_with("HTTP/1.0 200") {
        let status = response.lines().next().unwrap_or("empty response");
        return Err(format!("LAN peer rejected sync: {status}"));
    }

    let start = response
        .find("\r\n\r\n")
        .ok_or("malformed LAN HTTP response")?;
    serde_json::from_str::<Resp>(&response[start + 4..])
        .map_err(|e| format!("invalid LAN JSON response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_beacon_records_only_other_peers_matching_blinded_tags() {
        let mut cache = LanPeerCache::default();
        let my_tag = derive_lan_sender_tag("alice");
        let bob_tag = derive_lan_sender_tag("bob");
        let blinded_circle = "ab".repeat(32);

        // Own beacon is ignored
        cache.record_beacon(
            &my_tag,
            std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            &LanBeacon {
                version: 1,
                sender_tag: my_tag.clone(),
                p2p_port: 41000,
                blinded_circle_tags: vec![blinded_circle.clone()],
            },
        );
        assert!(cache.peers_for_tag(&blinded_circle).is_empty());

        // Bob's beacon is cached under the blinded tag
        cache.record_beacon(
            &my_tag,
            std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 22)),
            &LanBeacon {
                version: 1,
                sender_tag: bob_tag.clone(),
                p2p_port: 42000,
                blinded_circle_tags: vec![blinded_circle.clone(), "invalid-short".into()],
            },
        );
        let peers = cache.peers_for_tag(&blinded_circle);
        assert_eq!(
            peers,
            vec![SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 22)),
                42000
            )]
        );
        assert!(cache.peers_for_tag("invalid-short").is_empty());
        assert_eq!(cache.addr_for_sender(&bob_tag), Some(peers[0]));
        assert_eq!(cache.addr_for_sender(&my_tag), None);
    }
}
