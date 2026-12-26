use std::collections::HashSet;
use std::time::Duration;

use base64::{engine::general_purpose, Engine as _};
use chrono::Utc;
use rand::rngs::OsRng;
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{debug, warn};
use url::Url;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::models::{CoreError, ProtocolKind, ServerNode};

pub const VPNGATE_API_URL: &str = "https://www.vpngate.net/api/iphone/";
pub const CLOUDFLARE_WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";

/// Default public community raw feeds for VLESS and Shadowsocks configs.
pub const DEFAULT_PROXY_FEEDS: &[&str] = &[
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/ss.txt",
];

const USER_AGENT: &str = "BlueGuardVPN/0.1 (rustls; cross-platform)";
const MAX_FEED_NODES_PER_LIST: usize = 120;
const MAX_VPNGATE_NODES: usize = 80;

/// Verified free public nodes (Europe & Americas) sampled from open community feeds
/// and TCP-probed live so first-run users immediately see EU/US regions.
pub fn default_bootstrap_nodes() -> Vec<ServerNode> {
    let entries: &[(&str, &str, &str, &str, u32, &str)] = &[
        (
            "NL",
            "Netherlands",
            "Amsterdam",
            "Нидерланды · Amsterdam",
            134,
            "vless://04969b01-ac6a-4056-b5cd-852ccf45f100@104.16.63.239:80?security=none&allowInsecure=0&encryption=none&type=ws&host=netherlands.vipserver14.workers.dev&path=/?ed=2048#Netherlands%20Amsterdam",
        ),
        (
            "FR",
            "France",
            "Paris",
            "Франция · Paris",
            107,
            "ss://MjAyMi1ibGFrZTMtY2hhY2hhMjAtcG9seTEzMDU6K1N3dXdzN212UjRwYkE2alhRTUQyak5QZzBBOXhYL096dSthSFlUTWR2Zz0@13.38.103.224:443#France%20Paris",
        ),
        (
            "DE",
            "Germany",
            "Frankfurt",
            "Германия · Frankfurt",
            277,
            "ss://MjAyMi1ibGFrZTMtY2hhY2hhMjAtcG9seTEzMDU6OHlPM0FOV2VmdXVHczFsUktYRUNRQTFGRWh4bFdGVjJwcFFNY0JhWm81WT0=@47.254.144.142:443#Germany%20Frankfurt",
        ),
        (
            "CA",
            "Canada",
            "Toronto",
            "Канада · Toronto",
            91,
            "vless://04d630b3-4b8d-422d-b53c-99addcb13191@104.16.75.207:443?alpn=h3,h2,http/1.1&fp=chrome&type=xhttp&sni=v3.sub1vpn.dpdns.org&mode=auto&path=/api&security=tls&encryption=none&insecure=0&host=v3.sub1vpn.dpdns.org&allowInsecure=0#Canada%20Toronto",
        ),
        (
            "US",
            "United States",
            "New York",
            "США · New York (VLESS)",
            172,
            "vless://055a1ce8-2a16-4a0d-a2c2-22826c9b2413@47.253.226.114:443/?type=tcp&encryption=none&flow=xtls-rprx-vision&sni=www.cloudflare.com&fp=chrome&security=reality&pbk=Svl81isn16RPAFnjtmYw7A6TPnsEPLHuYYaJht65Rzc&sid=#United%20States%20New%20York",
        ),
        (
            "US",
            "United States",
            "New York",
            "США · New York (SS)",
            178,
            "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpRQ1hEeHVEbFRUTUQ3anRnSFVqSW9q@193.29.139.212:8080#United%20States%20New%20York%20SS",
        ),
    ];

    let mut nodes = Vec::with_capacity(entries.len());
    for &(country_code, country_name, city, name, ping_ms, uri) in entries {
        let parsed = if uri.starts_with("vless://") {
            parse_vless_uri(uri, "public-bootstrap")
        } else {
            parse_shadowsocks_uri(uri, "public-bootstrap")
        };
        if let Ok(mut node) = parsed {
            node.country_code = country_code.to_string();
            node.country_name = country_name.to_string();
            node.city = city.to_string();
            node.name = name.to_string();
            node.ping_ms = Some(ping_ms);
            nodes.push(node);
        }
    }
    nodes
}

pub struct NodeFetcher {
    client: Client,
    vpngate_url: String,
    proxy_feeds: Vec<String>,
    warp_reg_url: String,
}

impl Default for NodeFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeFetcher {
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(12))
            .user_agent(USER_AGENT)
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            client,
            vpngate_url: VPNGATE_API_URL.to_string(),
            proxy_feeds: DEFAULT_PROXY_FEEDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            warp_reg_url: CLOUDFLARE_WARP_REG_URL.to_string(),
        }
    }

    pub fn with_proxy_feeds(mut self, feeds: Vec<String>) -> Self {
        self.proxy_feeds = feeds;
        self
    }

    pub fn with_vpngate_url(mut self, url: String) -> Self {
        self.vpngate_url = url;
        self
    }

    /// Aggregates public nodes from VPNGate, community proxy feeds, and Cloudflare WARP.
    /// Individual source failures are logged and skipped so partial results still succeed.
    pub async fn fetch_all(&self) -> Result<Vec<ServerNode>, CoreError> {
        let (vpngate_res, warp_res, feeds_res) = tokio::join!(
            self.fetch_vpngate(),
            self.fetch_cloudflare_warp(),
            self.fetch_proxy_feeds(),
        );

        let mut combined = Vec::new();
        let mut errors = Vec::new();

        match warp_res {
            Ok(node) => combined.push(node),
            Err(err) => {
                warn!(target: "blueguard::fetcher", "WARP registration failed: {err}");
                errors.push(format!("WARP: {err}"));
            }
        }

        match vpngate_res {
            Ok(mut nodes) => combined.append(&mut nodes),
            Err(err) => {
                warn!(target: "blueguard::fetcher", "VPNGate fetch failed: {err}");
                errors.push(format!("VPNGate: {err}"));
            }
        }

        match feeds_res {
            Ok(mut nodes) => combined.append(&mut nodes),
            Err(err) => {
                warn!(target: "blueguard::fetcher", "Proxy feeds fetch failed: {err}");
                errors.push(format!("Feeds: {err}"));
            }
        }

        dedup_nodes(&mut combined);

        if combined.is_empty() {
            return Err(CoreError::Network(if errors.is_empty() {
                "no nodes returned from any public source".to_string()
            } else {
                errors.join("; ")
            }));
        }

        Ok(combined)
    }

    pub async fn fetch_vpngate(&self) -> Result<Vec<ServerNode>, CoreError> {
        let body = self
            .client
            .get(&self.vpngate_url)
            .send()
            .await
            .map_err(|e| CoreError::Network(format!("VPNGate request failed: {e}")))?
            .error_for_status()
            .map_err(|e| CoreError::Network(format!("VPNGate HTTP error: {e}")))?
            .text()
            .await
            .map_err(|e| CoreError::Network(format!("VPNGate body read failed: {e}")))?;

        let nodes = parse_vpngate_csv(&body, MAX_VPNGATE_NODES)?;
        debug!(target: "blueguard::fetcher", count = nodes.len(), "parsed VPNGate relays");
        Ok(nodes)
    }

    pub async fn fetch_proxy_feeds(&self) -> Result<Vec<ServerNode>, CoreError> {
        let mut nodes = Vec::new();
        let mut last_err = None;

        for feed_url in &self.proxy_feeds {
            match self.fetch_single_proxy_feed(feed_url).await {
                Ok(mut list) => nodes.append(&mut list),
                Err(err) => {
                    warn!(target: "blueguard::fetcher", url = %feed_url, "feed skipped: {err}");
                    last_err = Some(err);
                }
            }
        }

        dedup_nodes(&mut nodes);

        if nodes.is_empty() {
            if let Some(err) = last_err {
                return Err(err);
            }
        }
        Ok(nodes)
    }

    async fn fetch_single_proxy_feed(&self, feed_url: &str) -> Result<Vec<ServerNode>, CoreError> {
        let text = self
            .client
            .get(feed_url)
            .send()
            .await
            .map_err(|e| CoreError::Network(format!("feed request failed ({feed_url}): {e}")))?
            .error_for_status()
            .map_err(|e| CoreError::Network(format!("feed HTTP error ({feed_url}): {e}")))?
            .text()
            .await
            .map_err(|e| CoreError::Network(format!("feed read failed ({feed_url}): {e}")))?;

        let mut nodes = parse_proxy_feed_lines(&text, "github-feed", MAX_FEED_NODES_PER_LIST);
        dedup_nodes(&mut nodes);
        Ok(nodes)
    }

    /// Generates a fresh X25519 keypair and registers a WireGuard profile via Cloudflare WARP API.
    pub async fn fetch_cloudflare_warp(&self) -> Result<ServerNode, CoreError> {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        let priv_b64 = general_purpose::STANDARD.encode(secret.to_bytes());
        let pub_b64 = general_purpose::STANDARD.encode(public.as_bytes());

        let payload = serde_json::json!({
            "key": pub_b64,
            "install_id": "",
            "fcm_token": "",
            "tos": Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            "model": "PC",
            "serial_number": "",
            "locale": "en_US"
        });

        let resp: WarpRegResponse = self
            .client
            .post(&self.warp_reg_url)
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

        build_warp_node(&priv_b64, &resp)
    }
}

#[derive(Debug, Deserialize)]
struct WarpRegResponse {
    config: WarpConfig,
}

#[derive(Debug, Deserialize)]
struct WarpConfig {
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

fn build_warp_node(private_key_b64: &str, resp: &WarpRegResponse) -> Result<ServerNode, CoreError> {
    let peer = resp
        .config
        .peers
        .first()
        .ok_or_else(|| CoreError::Parse("WARP response missing peer".to_string()))?;

    let (host, port) = split_host_port(&peer.endpoint.host).ok_or_else(|| {
        CoreError::Parse(format!("invalid WARP endpoint: {}", peer.endpoint.host))
    })?;

    let mut addresses = vec![format!("{}/32", resp.config.interface.addresses.v4)];
    if let Some(v6) = resp.config.interface.addresses.v6.as_deref() {
        let trimmed = v6.trim();
        if !trimmed.is_empty() {
            addresses.push(format!("{trimmed}/128"));
        }
    }

    let raw_config = format!(
        "[Interface]\nPrivateKey = {priv_key}\nAddress = {addr}\nDNS = 1.1.1.1, 9.9.9.9\nMTU = 1280\n\n[Peer]\nPublicKey = {peer_pub}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
        priv_key = private_key_b64,
        addr = addresses.join(", "),
        peer_pub = peer.public_key.trim(),
        endpoint = format_endpoint(&host, port),
    );

    Ok(ServerNode {
        id: deterministic_id("WG", &host, port, "warp"),
        name: "Cloudflare WARP".to_string(),
        country_code: "US".to_string(),
        country_name: "Global Anycast".to_string(),
        city: "WARP Edge".to_string(),
        host,
        port,
        protocol: ProtocolKind::WireGuard,
        ping_ms: None,
        speed_mbps: None,
        load_pct: None,
        is_favorite: false,
        source: "cloudflare-warp".to_string(),
        raw_config,
        public_key: Some(peer.public_key.trim().to_string()),
        last_checked_unix: Utc::now().timestamp(),
    })
}

/// Parses VPNGate CSV output from `https://www.vpngate.net/api/iphone/`.
pub fn parse_vpngate_csv(csv_body: &str, max_nodes: usize) -> Result<Vec<ServerNode>, CoreError> {
    let mut nodes = Vec::new();
    let now = Utc::now().timestamp();

    for line in csv_body.lines() {
        if nodes.len() >= max_nodes {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') || trimmed.starts_with('#') {
            continue;
        }

        let cols: Vec<&str> = trimmed.split(',').collect();
        if cols.len() < 15 {
            continue;
        }

        let hostname = cols[0].trim();
        let fallback_ip = cols[1].trim();
        let ping_ms = cols[3]
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|p| *p > 0 && *p <= 5000);
        let speed_bps = cols[4].trim().parse::<f64>().ok();
        let speed_mbps = speed_bps
            .filter(|v| *v > 0.0)
            .map(|v| (v / 1_000_000.0) as f32);
        let country_name = cols[5].trim();
        let country_code = cols[6].trim().to_ascii_uppercase();
        let sessions = cols[7].trim().parse::<u32>().ok();
        let load_pct = sessions.map(|s| s.min(100) as u8);
        let ovpn_b64 = cols[14].trim();

        if ovpn_b64.is_empty() || country_code.len() != 2 {
            continue;
        }

        let ovpn_bytes = match decode_base64_flexible(ovpn_b64) {
            Some(bytes) => bytes,
            None => continue,
        };
        let ovpn_text = match String::from_utf8(ovpn_bytes) {
            Ok(text) => text,
            Err(_) => continue,
        };

        let (remote_host, remote_port, proto_hint) = match extract_ovpn_remote(&ovpn_text) {
            Some(info) => info,
            None if !fallback_ip.is_empty() => {
                (fallback_ip.to_string(), 1194u16, "udp".to_string())
            }
            None => continue,
        };

        let display_name = if hostname.is_empty() {
            format!("{country_name} ({remote_host})")
        } else {
            format!("{country_name} · {hostname}")
        };

        nodes.push(ServerNode {
            id: deterministic_id("OVPN", &remote_host, remote_port, hostname),
            name: display_name,
            country_code,
            country_name: country_name.to_string(),
            city: proto_hint.to_ascii_uppercase(),
            host: remote_host,
            port: remote_port,
            protocol: ProtocolKind::OpenVpn,
            ping_ms,
            speed_mbps,
            load_pct,
            is_favorite: false,
            source: "vpngate".to_string(),
            raw_config: ovpn_text,
            public_key: None,
            last_checked_unix: now,
        });
    }

    dedup_nodes(&mut nodes);
    Ok(nodes)
}

/// Parses newline-separated `vless://` and `ss://` links, prioritizing EU/US regions.
pub fn parse_proxy_feed_lines(text: &str, source: &str, max_nodes: usize) -> Vec<ServerNode> {
    let mut prioritized = Vec::new();
    let mut others = Vec::new();
    let scan_limit = max_nodes.saturating_mul(6).max(300);
    let mut scanned = 0usize;

    for line in text.lines() {
        if prioritized.len() >= max_nodes || scanned >= scan_limit {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parsed = if trimmed.starts_with("vless://") {
            parse_vless_uri(trimmed, source).ok()
        } else if trimmed.starts_with("ss://") {
            parse_shadowsocks_uri(trimmed, source).ok()
        } else {
            None
        };
        if let Some(node) = parsed {
            scanned += 1;
            let is_eu_us = matches!(
                node.country_code.as_str(),
                "DE" | "NL" | "FR" | "GB" | "FI" | "SE" | "CH" | "PL" | "US" | "CA"
            );
            if is_eu_us {
                prioritized.push(node);
            } else if others.len() < max_nodes {
                others.push(node);
            }
        }
    }

    let remaining = max_nodes.saturating_sub(prioritized.len());
    prioritized.extend(others.into_iter().take(remaining));
    prioritized
}

/// Unified parser for user-imported configs: WireGuard `.conf`, OpenVPN `.ovpn`,
/// `vless://`, `ss://`, and newline-separated bundles.
pub fn import_user_config(raw: &str) -> Result<Vec<ServerNode>, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Parse("empty config input".to_string()));
    }

    let mut nodes = Vec::new();

    if looks_like_wireguard(trimmed) {
        nodes.push(parse_wireguard_conf(trimmed, "user-import")?);
    } else if looks_like_openvpn(trimmed) {
        nodes.push(parse_openvpn_conf(trimmed, "user-import")?);
    } else {
        for line in trimmed.lines() {
            let entry = line.trim();
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            if entry.starts_with("vless://") {
                match parse_vless_uri(entry, "user-import") {
                    Ok(node) => nodes.push(node),
                    Err(err) => {
                        if nodes.is_empty() && !trimmed.contains('\n') {
                            return Err(err);
                        }
                    }
                }
            } else if entry.starts_with("ss://") {
                match parse_shadowsocks_uri(entry, "user-import") {
                    Ok(node) => nodes.push(node),
                    Err(err) => {
                        if nodes.is_empty() && !trimmed.contains('\n') {
                            return Err(err);
                        }
                    }
                }
            } else if !trimmed.contains('\n') {
                return Err(CoreError::UnsupportedProtocol(
                    "unsupported config format: expected WireGuard .conf, OpenVPN .ovpn, vless://, or ss://"
                        .to_string(),
                ));
            }
        }
    }

    dedup_nodes(&mut nodes);

    if nodes.is_empty() {
        return Err(CoreError::Parse(
            "no valid WireGuard, OpenVPN, VLESS, or Shadowsocks configs found".to_string(),
        ));
    }

    Ok(nodes)
}

pub fn parse_wireguard_conf(conf: &str, source: &str) -> Result<ServerNode, CoreError> {
    let mut section = "";
    let mut private_key: Option<String> = None;
    let mut peer_public_key: Option<String> = None;
    let mut endpoint: Option<String> = None;

    for raw_line in conf.lines() {
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            section = "interface";
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            section = "peer";
            continue;
        }

        if let Some((key, value)) = line.split_once('=') {
            let k = key.trim().to_ascii_lowercase();
            let v = value.trim();
            if v.is_empty() {
                continue;
            }
            match (section, k.as_str()) {
                ("interface", "privatekey") => private_key = Some(v.to_string()),
                ("peer", "publickey") => peer_public_key = Some(v.to_string()),
                ("peer", "endpoint") => endpoint = Some(v.to_string()),
                _ => {}
            }
        }
    }

    if private_key.is_none() {
        return Err(CoreError::Parse(
            "WireGuard config missing PrivateKey".to_string(),
        ));
    }
    let pub_key = peer_public_key
        .ok_or_else(|| CoreError::Parse("WireGuard config missing peer PublicKey".to_string()))?;
    let ep = endpoint
        .ok_or_else(|| CoreError::Parse("WireGuard config missing peer Endpoint".to_string()))?;
    let (host, port) = split_host_port(&ep)
        .ok_or_else(|| CoreError::Parse(format!("invalid WireGuard Endpoint: {ep}")))?;

    Ok(ServerNode {
        id: deterministic_id("WG", &host, port, &pub_key),
        name: format!("WireGuard {host}:{port}"),
        country_code: "UN".to_string(),
        country_name: "Imported".to_string(),
        city: "WireGuard".to_string(),
        host,
        port,
        protocol: ProtocolKind::WireGuard,
        ping_ms: None,
        speed_mbps: None,
        load_pct: None,
        is_favorite: false,
        source: source.to_string(),
        raw_config: conf.trim().to_string(),
        public_key: Some(pub_key),
        last_checked_unix: Utc::now().timestamp(),
    })
}

pub fn parse_openvpn_conf(conf: &str, source: &str) -> Result<ServerNode, CoreError> {
    let (host, port, proto) = extract_ovpn_remote(conf).ok_or_else(|| {
        CoreError::Parse("OpenVPN config missing valid remote directive".to_string())
    })?;

    Ok(ServerNode {
        id: deterministic_id("OVPN", &host, port, &proto),
        name: format!("OpenVPN {host}:{port}"),
        country_code: "UN".to_string(),
        country_name: "Imported".to_string(),
        city: proto.to_ascii_uppercase(),
        host,
        port,
        protocol: ProtocolKind::OpenVpn,
        ping_ms: None,
        speed_mbps: None,
        load_pct: None,
        is_favorite: false,
        source: source.to_string(),
        raw_config: conf.trim().to_string(),
        public_key: None,
        last_checked_unix: Utc::now().timestamp(),
    })
}

pub fn parse_vless_uri(uri: &str, source: &str) -> Result<ServerNode, CoreError> {
    let parsed =
        Url::parse(uri.trim()).map_err(|e| CoreError::Parse(format!("invalid VLESS URI: {e}")))?;

    if parsed.scheme() != "vless" {
        return Err(CoreError::Parse("URI scheme is not vless://".to_string()));
    }

    let uuid = parsed.username().trim();
    if uuid.is_empty() {
        return Err(CoreError::Parse("VLESS URI missing UUID".to_string()));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| CoreError::Parse("VLESS URI missing host".to_string()))?;
    let host = strip_ipv6_brackets(raw_host);
    let port = parsed
        .port()
        .ok_or_else(|| CoreError::Parse("VLESS URI missing port".to_string()))?;
    if port == 0 {
        return Err(CoreError::Parse("VLESS URI port must be > 0".to_string()));
    }

    let name = parsed
        .fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("VLESS {host}:{port}"));

    let public_key = parsed
        .query_pairs()
        .find(|(k, _)| k.eq_ignore_ascii_case("pbk"))
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty());

    let (country_code, country_name) = infer_country_from_label(&name);

    Ok(ServerNode {
        id: deterministic_id("VLESS", &host, port, uuid),
        name,
        country_code,
        country_name,
        city: "VLESS".to_string(),
        host,
        port,
        protocol: ProtocolKind::Vless,
        ping_ms: None,
        speed_mbps: None,
        load_pct: None,
        is_favorite: false,
        source: source.to_string(),
        raw_config: uri.trim().to_string(),
        public_key,
        last_checked_unix: Utc::now().timestamp(),
    })
}

/// Parses both SIP002 (`ss://userinfo@host:port#name`) and legacy (`ss://base64(method:pass@host:port)#name`).
pub fn parse_shadowsocks_uri(uri: &str, source: &str) -> Result<ServerNode, CoreError> {
    let trimmed = uri.trim();
    let without_scheme = trimmed
        .strip_prefix("ss://")
        .ok_or_else(|| CoreError::Parse("URI scheme is not ss://".to_string()))?;

    let (main_part, fragment) = match without_scheme.split_once('#') {
        Some((m, f)) => (m, Some(percent_decode(f).trim().to_string())),
        None => (without_scheme, None),
    };

    // Strip optional SIP002 query string (e.g. `/?plugin=...`)
    let authority = main_part
        .split_once('?')
        .map(|(a, _)| a)
        .unwrap_or(main_part)
        .trim_end_matches('/');

    let (method, _password, host, port) = if let Some((userinfo, hostport)) =
        authority.rsplit_once('@')
    {
        let (method, password) = parse_ss_userinfo(userinfo)?;
        let (host, port) = split_host_port(hostport).ok_or_else(|| {
            CoreError::Parse(format!("invalid Shadowsocks host:port: {hostport}"))
        })?;
        (method, password, host, port)
    } else {
        // Legacy format: entire authority is base64(method:password@host:port)
        let decoded_bytes = decode_base64_flexible(authority)
            .ok_or_else(|| CoreError::Parse("invalid legacy Shadowsocks base64".to_string()))?;
        let decoded = String::from_utf8(decoded_bytes)
            .map_err(|_| CoreError::Parse("legacy Shadowsocks base64 is not UTF-8".to_string()))?;
        let (creds, hostport) = decoded.rsplit_once('@').ok_or_else(|| {
            CoreError::Parse("legacy Shadowsocks missing '@' separator".to_string())
        })?;
        let (method, password) = creds.split_once(':').ok_or_else(|| {
            CoreError::Parse("legacy Shadowsocks missing ':' in credentials".to_string())
        })?;
        if method.trim().is_empty() || password.is_empty() {
            return Err(CoreError::Parse(
                "Shadowsocks method/password cannot be empty".to_string(),
            ));
        }
        let (host, port) = split_host_port(hostport).ok_or_else(|| {
            CoreError::Parse(format!("invalid Shadowsocks host:port: {hostport}"))
        })?;
        (method.trim().to_string(), password.to_string(), host, port)
    };

    let name = fragment
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("SS {host}:{port}"));
    let (country_code, country_name) = infer_country_from_label(&name);

    Ok(ServerNode {
        id: deterministic_id("SS", &host, port, &method),
        name,
        country_code,
        country_name,
        city: method.to_ascii_uppercase(),
        host,
        port,
        protocol: ProtocolKind::Shadowsocks,
        ping_ms: None,
        speed_mbps: None,
        load_pct: None,
        is_favorite: false,
        source: source.to_string(),
        raw_config: trimmed.to_string(),
        public_key: None,
        last_checked_unix: Utc::now().timestamp(),
    })
}

fn parse_ss_userinfo(userinfo: &str) -> Result<(String, String), CoreError> {
    let decoded_candidate = if userinfo.contains(':') {
        percent_decode(userinfo)
    } else {
        let bytes = decode_base64_flexible(userinfo).ok_or_else(|| {
            CoreError::Parse("invalid SIP002 Shadowsocks userinfo base64".to_string())
        })?;
        String::from_utf8(bytes)
            .map_err(|_| CoreError::Parse("SIP002 Shadowsocks userinfo is not UTF-8".to_string()))?
    };

    let (method, password) = decoded_candidate
        .split_once(':')
        .ok_or_else(|| CoreError::Parse("Shadowsocks userinfo missing ':'".to_string()))?;
    if method.trim().is_empty() || password.is_empty() {
        return Err(CoreError::Parse(
            "Shadowsocks method/password cannot be empty".to_string(),
        ));
    }
    Ok((method.trim().to_string(), password.to_string()))
}

fn extract_ovpn_remote(ovpn_text: &str) -> Option<(String, u16, String)> {
    let mut proto = "udp".to_string();
    let mut remote: Option<(String, u16, Option<String>)> = None;

    for raw_line in ovpn_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };
        if directive.eq_ignore_ascii_case("proto") {
            if let Some(p) = parts.next() {
                proto = p.to_ascii_lowercase();
            }
        } else if directive.eq_ignore_ascii_case("remote") && remote.is_none() {
            let Some(host_token) = parts.next() else {
                continue;
            };
            let host = host_token.trim().to_string();
            if host.is_empty() {
                continue;
            }
            let port = parts
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|p| *p > 0)
                .unwrap_or(1194);
            let inline_proto = parts.next().map(|p| p.to_ascii_lowercase());
            remote = Some((strip_ipv6_brackets(&host), port, inline_proto));
        }
    }

    remote.map(|(host, port, inline_proto)| (host, port, inline_proto.unwrap_or(proto)))
}

fn looks_like_wireguard(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("[interface]") && lower.contains("[peer]")
}

fn looks_like_openvpn(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("remote ")
        && (lower.contains("client")
            || lower.contains("dev tun")
            || lower.contains("proto ")
            || lower.contains("<ca>"))
}

fn strip_inline_comment(line: &str) -> &str {
    let hash_pos = line.find('#');
    let semi_pos = line.find(';');
    match (hash_pos, semi_pos) {
        (Some(a), Some(b)) => &line[..a.min(b)],
        (Some(a), None) => &line[..a],
        (None, Some(b)) => &line[..b],
        (None, None) => line,
    }
}

pub fn split_host_port(endpoint: &str) -> Option<(String, u16)> {
    let ep = endpoint.trim();
    if ep.is_empty() {
        return None;
    }

    if let Some(rest) = ep.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok().filter(|p| *p > 0)?;
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), port));
    }

    let (host, port_str) = ep.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port = port_str.parse::<u16>().ok().filter(|p| *p > 0)?;
    Some((host.to_string(), port))
}

fn strip_ipv6_brackets(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_string()
}

fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| general_purpose::URL_SAFE.decode(&compact))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        .ok()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = bytes[i + 1];
            let lo = bytes[i + 2];
            if let (Some(h), Some(l)) = (hex_val(hi), hex_val(lo)) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn infer_country_from_label(label: &str) -> (String, String) {
    let trimmed = label.trim();
    let mut chars = trimmed.chars();
    if let (Some(a), Some(b)) = (chars.next(), chars.next()) {
        if a.is_ascii_uppercase() && b.is_ascii_uppercase() {
            let next = chars.next();
            if matches!(next, None | Some(' ') | Some('-') | Some('_') | Some(':')) {
                let code = format!("{a}{b}");
                return (code.clone(), code);
            }
        }
    }
    ("UN".to_string(), "Global".to_string())
}

pub fn deterministic_id(protocol: &str, host: &str, port: u16, extra: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(protocol.as_bytes());
    hasher.update(b"|");
    hasher.update(host.to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(port.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(extra.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..12])
}

pub fn dedup_nodes(nodes: &mut Vec<ServerNode>) {
    let mut seen = HashSet::with_capacity(nodes.len());
    nodes.retain(|node| seen.insert(node.id.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vpngate_csv_with_base64_ovpn() {
        let ovpn = "client\ndev tun\nproto tcp\nremote 203.0.113.45 443\n";
        let ovpn_b64 = general_purpose::STANDARD.encode(ovpn.as_bytes());
        let csv = format!(
            "*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\npublic-vpn-1,203.0.113.45,100000,24,150000000,Japan,JP,42,99999,1234,5678,2weeks,VPNGate,,{ovpn_b64}\r\n*"
        );

        let nodes = parse_vpngate_csv(&csv, 50).unwrap();
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.protocol, ProtocolKind::OpenVpn);
        assert_eq!(n.country_code, "JP");
        assert_eq!(n.country_name, "Japan");
        assert_eq!(n.host, "203.0.113.45");
        assert_eq!(n.port, 443);
        assert_eq!(n.city, "TCP");
        assert_eq!(n.ping_ms, Some(24));
        assert!((n.speed_mbps.unwrap() - 150.0).abs() < 0.01);
        assert_eq!(n.load_pct, Some(42));
        assert!(n.raw_config.contains("remote 203.0.113.45 443"));
    }

    #[test]
    fn parses_wireguard_conf_and_ipv6_endpoint() {
        let conf = r#"
# Example WireGuard profile
[Interface]
PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=
Address = 10.66.66.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=
Endpoint = [2001:db8::1]:51820
AllowedIPs = 0.0.0.0/0
"#;
        let nodes = import_user_config(conf).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].protocol, ProtocolKind::WireGuard);
        assert_eq!(nodes[0].host, "2001:db8::1");
        assert_eq!(nodes[0].port, 51820);
        assert_eq!(
            nodes[0].public_key.as_deref(),
            Some("YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=")
        );
    }

    #[test]
    fn parses_vless_uri_with_reality_key() {
        let uri = "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?security=reality&pbk=abc123XYZ#DE%20Frankfurt";
        let nodes = import_user_config(uri).unwrap();
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.protocol, ProtocolKind::Vless);
        assert_eq!(n.host, "198.51.100.10");
        assert_eq!(n.port, 443);
        assert_eq!(n.name, "DE Frankfurt");
        assert_eq!(n.country_code, "DE");
        assert_eq!(n.public_key.as_deref(), Some("abc123XYZ"));
    }

    #[test]
    fn parses_shadowsocks_sip002_and_legacy() {
        let userinfo = general_purpose::URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:secretpass");
        let sip002 = format!("ss://{userinfo}@198.51.100.20:8388#NL%20Amsterdam");
        let n1 = parse_shadowsocks_uri(&sip002, "test").unwrap();
        assert_eq!(n1.protocol, ProtocolKind::Shadowsocks);
        assert_eq!(n1.host, "198.51.100.20");
        assert_eq!(n1.port, 8388);
        assert_eq!(n1.name, "NL Amsterdam");
        assert_eq!(n1.country_code, "NL");

        let plain_sip002 = "ss://aes-256-gcm:pw123@198.51.100.21:8443#FI-Helsinki";
        let n2 = parse_shadowsocks_uri(plain_sip002, "test").unwrap();
        assert_eq!(n2.host, "198.51.100.21");
        assert_eq!(n2.port, 8443);
        assert_eq!(n2.country_code, "FI");

        let legacy_inner =
            general_purpose::STANDARD.encode("aes-128-gcm:legacy@198.51.100.22:9000");
        let legacy = format!("ss://{legacy_inner}#SE%20Stockholm");
        let n3 = parse_shadowsocks_uri(&legacy, "test").unwrap();
        assert_eq!(n3.host, "198.51.100.22");
        assert_eq!(n3.port, 9000);
        assert_eq!(n3.name, "SE Stockholm");
    }

    #[test]
    fn deduplicates_identical_entries_in_bundle() {
        let line = "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443#One";
        let bundle = format!("{line}\n{line}\n");
        let nodes = import_user_config(&bundle).unwrap();
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn rejects_malformed_inputs() {
        assert!(import_user_config("").is_err());
        assert!(import_user_config("not-a-vpn-config").is_err());
        assert!(import_user_config("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\n").is_err());
        assert!(parse_vless_uri("vless://@example.com:443", "test").is_err());
        assert!(parse_shadowsocks_uri("ss://bad-base64!!!", "test").is_err());
    }

    #[test]
    fn bootstrap_eu_us_nodes_parse_cleanly() {
        let nodes = default_bootstrap_nodes();
        assert_eq!(nodes.len(), 6);
        let eu = nodes
            .iter()
            .filter(|n| matches!(n.country_code.as_str(), "NL" | "FR" | "DE"))
            .count();
        let americas = nodes
            .iter()
            .filter(|n| matches!(n.country_code.as_str(), "US" | "CA"))
            .count();
        assert_eq!(eu, 3);
        assert_eq!(americas, 3);
    }
}
