use base64::prelude::*;
use qrcode::render::svg;
use qrcode::QrCode;

const SAFETY_NUM_DOMAIN: &[u8] = b"hearth-safety-number-v1\0";
const SAFETY_NUM_ITERATIONS: usize = 5200;

/// Render any UTF-8 payload (invite URI, bridge introduction URI, safety fingerprint)
/// as a crisp black-on-white SVG `data:image/svg+xml;base64,...` URI.
/// Safe under Hearth's strict `img-src 'self' data:; script-src 'self'` CSP.
pub fn render_qr_svg_data_uri(payload: &str) -> Result<String, String> {
    let code = QrCode::new(payload.as_bytes())
        .map_err(|e| format!("failed to encode QR code: {e}"))?;
    let svg_str = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .quiet_zone(true)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        BASE64_STANDARD.encode(svg_str.as_bytes())
    ))
}

/// Compute a symmetric, order-independent 60-digit Safety Number (12 groups of 5 digits)
/// from two peers' `(peer_id, ed25519_signing_pk_hex)`.
/// Both Alice and Bob derive the exact same Safety Number to compare in person or via QR.
pub fn compute_safety_number(
    peer_id_a: &str,
    pk_a: &str,
    peer_id_b: &str,
    pk_b: &str,
) -> String {
    let mut pair = [
        (peer_id_a.trim().to_ascii_lowercase(), pk_a.trim().to_ascii_lowercase()),
        (peer_id_b.trim().to_ascii_lowercase(), pk_b.trim().to_ascii_lowercase()),
    ];
    pair.sort();

    let mut digest = [0u8; 32];
    let mut hasher = blake3::Hasher::new();
    hasher.update(SAFETY_NUM_DOMAIN);
    hasher.update(pair[0].0.as_bytes());
    hasher.update(b":");
    hasher.update(pair[0].1.as_bytes());
    hasher.update(b"|");
    hasher.update(pair[1].0.as_bytes());
    hasher.update(b":");
    hasher.update(pair[1].1.as_bytes());
    digest.copy_from_slice(hasher.finalize().as_bytes());

    for _ in 0..SAFETY_NUM_ITERATIONS {
        let mut h = blake3::Hasher::new();
        h.update(&digest);
        h.update(pair[0].1.as_bytes());
        h.update(pair[1].1.as_bytes());
        digest.copy_from_slice(h.finalize().as_bytes());
    }

    // Expand 32-byte digest into 60 bytes via BLAKE3 XOF and map 12 x 5-byte chunks to 5-digit groups
    let mut xof_out = [0u8; 60];
    let mut xof = blake3::Hasher::new();
    xof.update(b"hearth-safety-expand-v1\0");
    xof.update(&digest);
    xof.finalize_xof().fill(&mut xof_out);

    let mut groups = Vec::with_capacity(12);
    for chunk in xof_out.chunks_exact(5) {
        let val = ((chunk[0] as u64) << 32)
            | ((chunk[1] as u64) << 24)
            | ((chunk[2] as u64) << 16)
            | ((chunk[3] as u64) << 8)
            | (chunk[4] as u64);
        groups.push(format!("{:05}", val % 100_000));
    }
    groups.join(" ")
}

/// Build both the 60-digit Safety Number and its scannable QR SVG data URI.
pub fn safety_number_with_qr(
    my_peer_id: &str,
    my_pk: &str,
    their_peer_id: &str,
    their_pk: &str,
) -> Result<(String, String), String> {
    let number = compute_safety_number(my_peer_id, my_pk, their_peer_id, their_pk);
    let qr_payload = format!("hearth://safety/v1/{}", number.replace(' ', ""));
    let qr_svg = render_qr_svg_data_uri(&qr_payload)?;
    Ok((number, qr_svg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_number_is_symmetric_and_detects_key_substitution() {
        let a_id = "aaaa1111";
        let a_pk = "11".repeat(32);
        let b_id = "bbbb2222";
        let b_pk = "22".repeat(32);
        let evil_pk = "99".repeat(32);

        let ab = compute_safety_number(a_id, &a_pk, b_id, &b_pk);
        let ba = compute_safety_number(b_id, &b_pk, a_id, &a_pk);
        assert_eq!(ab, ba);
        assert_eq!(ab.split(' ').count(), 12);
        assert!(ab.split(' ').all(|g| g.len() == 5 && g.chars().all(|c| c.is_ascii_digit())));

        let mitm = compute_safety_number(a_id, &a_pk, b_id, &evil_pk);
        assert_ne!(ab, mitm);
    }

    #[test]
    fn renders_valid_svg_data_uri_qr_code() {
        let uri = render_qr_svg_data_uri("hearth://circle-invite/v1/example-token").unwrap();
        assert!(uri.starts_with("data:image/svg+xml;base64,"));
        let decoded = BASE64_STANDARD
            .decode(uri.strip_prefix("data:image/svg+xml;base64,").unwrap())
            .unwrap();
        let svg = String::from_utf8(decoded).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
    }
}
