use base64::{engine::general_purpose, Engine as _};
use chrono::Utc;
use rand::rngs::OsRng;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::dns_filter::MTU_FIXED;
use crate::models::{CoreError, ProtocolKind, ServerNode};

pub const CLOUDFLARE_WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";
pub const WARP_SOURCE: &str = "cloudflare-warp";
pub const WARP_DISPLAY_NAME: &str = "Оптимальный (WARP / Медиа)";

/// Anonymous Cloudflare WARP WireGuard profile with automatic zeroization of the private key.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct WarpProfile {
    pub private_key_b64: String,
    #[zeroize(skip)]
    pub public_key_b64: String,
    #[zeroize(skip)]
    pub client_id_b64: String,
    #[zeroize(skip)]
    pub reserved: [u8; 3],
    #[zeroize(skip)]
    pub endpoint_host: String,
    #[zeroize(skip)]
    pub endpoint_port: u16,
    #[zeroize(skip)]
    pub address_v4: String,
    #[zeroize(skip)]
    pub address_v6: Option<String>,
    #[zeroize(skip)]
    pub peer_public_key_b64: String,
    #[zeroize(skip)]
    pub created_unix: i64,
}

#[derive(Debug, Deserialize)]
struct WarpRegResponse {
    config: WarpConfig,
}

#[derive(Debug, Deserialize)]
struct WarpConfig {
    #[serde(default)]
    client_id: Option<String>,
    peers: Vec<WarpPeer>,
    interface: WarpInterface,
}

#[derive(Debug, Deserialize)]
struct WarpPeer {
    public_key: String,
    endpoint: WarpEndpoint,
}

#[derive(Debug, Deserialize)]
struct WarpEndpoint {
    host: String,
}

#[derive(Debug, Deserialize)]
struct WarpInterface {
    addresses: WarpAddresses,
}

#[derive(Debug, Deserialize)]
struct WarpAddresses {
    v4: String,
    v6: Option<String>,
}

/// Decodes the 3-byte WARP `reserved` header field from Cloudflare's base64 `client_id`.
pub fn decode_reserved_from_client_id(client_id_b64: &str) -> Result<[u8; 3], CoreError> {
    let compact: String = client_id_b64
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(CoreError::Parse("WARP client_id is empty".to_string()));
    }
    let decoded = general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| general_purpose::URL_SAFE.decode(&compact))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|err| CoreError::Parse(format!("invalid WARP client_id base64: {err}")))?;
    if decoded.len() < 3 {
        return Err(CoreError::Parse(format!(
            "WARP client_id must decode to at least 3 bytes, got {}",
            decoded.len()
        )));
    }
    Ok([decoded[0], decoded[1], decoded[2]])
}

/// Injects Cloudflare WARP's 3-byte `reserved` tag into WireGuard header bytes `1..4`
/// for message types `1..=4`.
pub fn apply_warp_reserved_header(packet: &mut [u8], reserved: [u8; 3]) -> bool {
    if packet.len() >= 4 && matches!(packet[0], 1..=4) {
        packet[1..4].copy_from_slice(&reserved);
        return true;
    }
    false
}

/// Zeroes WireGuard header bytes `1..4` so boringtun accepts incoming WARP packets.
pub fn strip_warp_reserved_header(packet: &mut [u8]) -> bool {
    if packet.len() >= 4 && matches!(packet[0], 1..=4) {
        packet[1..4].copy_from_slice(&[0, 0, 0]);
        return true;
    }
    false
}

/// Extracts Cloudflare WARP's 3-byte `reserved` field from `# Reserved = a, b, c`
/// or `# ClientId = <base64>` comments in a WireGuard config.
pub fn extract_warp_reserved_from_conf(raw_conf: &str) -> Option<[u8; 3]> {
    let mut from_client_id = None;
    for raw_line in raw_conf.lines() {
        let trimmed = raw_line.trim();
        let comment = trimmed
            .strip_prefix('#')
            .or_else(|| trimmed.strip_prefix(';'))
            .map(str::trim);
        let Some(body) = comment else {
            continue;
        };
        let Some((key, value)) = body.split_once('=') else {
            continue;
        };
        let k = key.trim().to_ascii_lowercase();
        let v = value.trim();
        if k == "reserved" {
            let parts: Vec<&str> = v.split(',').map(str::trim).collect();
            if parts.len() == 3 {
                if let (Ok(a), Ok(b), Ok(c)) = (
                    parts[0].parse::<u8>(),
                    parts[1].parse::<u8>(),
                    parts[2].parse::<u8>(),
                ) {
                    return Some([a, b, c]);
                }
            }
        } else if (k == "clientid" || k == "client_id") && from_client_id.is_none() {
            if let Ok(res) = decode_reserved_from_client_id(v) {
                from_client_id = Some(res);
            }
        }
    }
    from_client_id
}

/// Registers an anonymous Curve25519 Cloudflare WARP profile against `reg_url`.
pub async fn register_free_warp(client: &Client, reg_url: &str) -> Result<WarpProfile, CoreError> {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let mut secret_bytes = secret.to_bytes();
    let priv_b64 = general_purpose::STANDARD.encode(secret_bytes);
    secret_bytes.zeroize();
    let pub_b64 = general_purpose::STANDARD.encode(public.as_bytes());
    drop(secret);

    let payload = serde_json::json!({
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        "model": "PC",
        "serial_number": "",
        "locale": "en_US"
    });

    let resp: WarpRegResponse = client
        .post(reg_url)
        .header("CF-Client-Version", "a-6.11-2223")
        .json(&payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(format!("WARP registration failed: {e}")))?
        .error_for_status()
        .map_err(|e| CoreError::Network(format!("WARP HTTP error: {e}")))?
        .json()
        .await
        .map_err(|e| CoreError::Parse(format!("WARP JSON parse failed: {e}")))?;

    let peer = resp
        .config
        .peers
        .first()
        .ok_or_else(|| CoreError::Parse("WARP response missing peer".to_string()))?;

    let (endpoint_host, endpoint_port) = split_host_port(&peer.endpoint.host).ok_or_else(|| {
        CoreError::Parse(format!("invalid WARP endpoint: {}", peer.endpoint.host))
    })?;

    let client_id_b64 = resp.config.client_id.unwrap_or_default().trim().to_string();
    let reserved = if client_id_b64.is_empty() {
        [0, 0, 0]
    } else {
        decode_reserved_from_client_id(&client_id_b64)?
    };

    Ok(WarpProfile {
        private_key_b64: priv_b64,
        public_key_b64: pub_b64,
        client_id_b64,
        reserved,
        endpoint_host,
        endpoint_port,
        address_v4: resp.config.interface.addresses.v4.trim().to_string(),
        address_v6: resp
            .config
            .interface
            .addresses
            .v6
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        peer_public_key_b64: peer.public_key.trim().to_string(),
        created_unix: Utc::now().timestamp(),
    })
}

/// Converts a `WarpProfile` into a top-tier `ServerNode` with `media_ready = true`
/// and `MTU = 1280`.
pub fn build_warp_server_node(profile: &WarpProfile) -> ServerNode {
    let mut addresses = vec![format!("{}/32", profile.address_v4)];
    if let Some(v6) = profile.address_v6.as_deref() {
        let trimmed = v6.trim();
        if !trimmed.is_empty() {
            addresses.push(format!("{trimmed}/128"));
        }
    }

    let endpoint = format_endpoint(&profile.endpoint_host, profile.endpoint_port);
    let reserved = if profile.reserved != [0, 0, 0] {
        profile.reserved
    } else {
        decode_reserved_from_client_id(&profile.client_id_b64).unwrap_or([0, 0, 0])
    };

    let mut header_comments = format!(
        "# Reserved = {}, {}, {}\n",
        reserved[0], reserved[1], reserved[2]
    );
    if !profile.client_id_b64.is_empty() {
        header_comments.push_str(&format!("# ClientId = {}\n", profile.client_id_b64));
    }

    let raw_config = format!(
        "{header_comments}[Interface]\nPrivateKey = {priv_key}\nAddress = {addr}\nDNS = 1.1.1.1, 9.9.9.9\nMTU = {mtu}\n\n[Peer]\nPublicKey = {peer_pub}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
        priv_key = profile.private_key_b64,
        addr = addresses.join(", "),
        mtu = MTU_FIXED,
        peer_pub = profile.peer_public_key_b64,
    );

    ServerNode {
        id: deterministic_warp_id(&profile.endpoint_host, profile.endpoint_port),
        name: WARP_DISPLAY_NAME.to_string(),
        country_code: "US".to_string(),
        country_name: "Global Anycast".to_string(),
        city: "WARP Edge".to_string(),
        host: profile.endpoint_host.clone(),
        port: profile.endpoint_port,
        protocol: ProtocolKind::WireGuard,
        ping_ms: None,
        speed_mbps: None,
        load_pct: None,
        is_favorite: false,
        source: WARP_SOURCE.to_string(),
        raw_config,
        public_key: Some(profile.peer_public_key_b64.clone()),
        last_checked_unix: Utc::now().timestamp(),
        media_ready: true,
    }
}

fn split_host_port(endpoint: &str) -> Option<(String, u16)> {
    let ep = endpoint.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port_str) = ep.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn deterministic_warp_id(host: &str, port: u16) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"WG|");
    hasher.update(host.to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(port.to_string().as_bytes());
    hasher.update(b"|warp");
    let digest = hasher.finalize();
    hex::encode(&digest[..12])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile() -> WarpProfile {
        WarpProfile {
            private_key_b64: general_purpose::STANDARD.encode([1u8; 32]),
            public_key_b64: general_purpose::STANDARD.encode([2u8; 32]),
            client_id_b64: general_purpose::STANDARD.encode([12, 34, 56]),
            reserved: [12, 34, 56],
            endpoint_host: "engage.cloudflareclient.com".to_string(),
            endpoint_port: 2408,
            address_v4: "172.16.0.2".to_string(),
            address_v6: Some("2606:4700:110::2".to_string()),
            peer_public_key_b64: general_purpose::STANDARD.encode([3u8; 32]),
            created_unix: 1_700_000_000,
        }
    }

    #[test]
    fn decodes_reserved_from_client_id() {
        let client_id = general_purpose::STANDARD.encode([0x12, 0x34, 0x56, 0x78]);
        assert_eq!(
            decode_reserved_from_client_id(&client_id).unwrap(),
            [0x12, 0x34, 0x56]
        );
        let short = general_purpose::STANDARD.encode([1, 2]);
        assert!(decode_reserved_from_client_id(&short).is_err());
    }

    #[test]
    fn applies_and_strips_warp_reserved_header_roundtrip() {
        let mut pkt = vec![4u8, 0, 0, 0, 9, 8, 7, 6];
        assert!(apply_warp_reserved_header(&mut pkt, [10, 20, 30]));
        assert_eq!(&pkt[1..4], &[10, 20, 30]);
        assert_eq!(&pkt[4..], &[9, 8, 7, 6]);

        assert!(strip_warp_reserved_header(&mut pkt));
        assert_eq!(&pkt[1..4], &[0, 0, 0]);
        assert_eq!(&pkt[4..], &[9, 8, 7, 6]);

        let mut bad_type = vec![5u8, 0, 0, 0];
        assert!(!apply_warp_reserved_header(&mut bad_type, [1, 2, 3]));
        assert!(!strip_warp_reserved_header(&mut bad_type));
    }

    #[test]
    fn builds_warp_server_node_and_extracts_reserved() {
        let profile = sample_profile();
        let node = build_warp_server_node(&profile);
        assert_eq!(node.name, WARP_DISPLAY_NAME);
        assert_eq!(node.source, WARP_SOURCE);
        assert_eq!(node.protocol, ProtocolKind::WireGuard);
        assert!(node.media_ready);
        assert!(node.raw_config.contains("MTU = 1280"));
        assert!(node.raw_config.contains("# Reserved = 12, 34, 56"));
        assert_eq!(
            extract_warp_reserved_from_conf(&node.raw_config),
            Some([12, 34, 56])
        );
    }

    #[test]
    fn extracts_reserved_from_client_id_comment() {
        let client_id = general_purpose::STANDARD.encode([99, 100, 101]);
        let conf = format!("# ClientId = {client_id}\n[Interface]\n");
        assert_eq!(extract_warp_reserved_from_conf(&conf), Some([99, 100, 101]));
    }
}
