use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

use boringtun::noise::{Tunn, TunnResult};
use serde::Serialize;
use tokio::runtime::{Builder, Runtime};

use crate::dns_filter::{self, DnsLruCache};
use crate::metrics::current_rss_mb;
use crate::models::{CoreError, ProtocolKind};
use crate::tunnel::{build_boringtun, parse_wireguard_config};
use crate::updater;
use crate::warp;

pub const IOS_EXT_MEMORY_LIMIT_MB: f32 = 50.0;
pub const IOS_EXT_SOFT_WARN_MB: f32 = 35.0;
pub const IOS_DNS_CACHE_CAPACITY: usize = 256;

const PACKET_BUF_SIZE: usize = 4096;
const MAX_TX_QUEUE_LEN: usize = 64;
const MAX_LOCAL_RX_QUEUE_LEN: usize = 32;
const MAX_DECAP_DRAIN_ITERS: usize = 8;

static IOS_RUNTIME: OnceLock<Runtime> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ExcludedRouteJson {
    address: String,
    mask: String,
}

/// Returns the shared single-threaded Tokio runtime used for non-packet async tasks
/// (such as update checks) inside the iOS NetworkExtension memory budget.
pub fn get_or_init_ios_runtime() -> Result<&'static Runtime, CoreError> {
    if let Some(rt) = IOS_RUNTIME.get() {
        return Ok(rt);
    }
    let built = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| {
            CoreError::Tunnel(format!("failed to build current_thread runtime: {err}"))
        })?;
    let _ = IOS_RUNTIME.set(built);
    IOS_RUNTIME
        .get()
        .ok_or_else(|| CoreError::Tunnel("iOS runtime initialization race".to_string()))
}

/// Low-memory WireGuard packet processor for iOS `NEPacketTunnelProvider`.
///
/// The packet path is synchronous and zero-spawn to keep resident memory well below
/// the 50 MB NetworkExtension jetsam limit.
pub struct IosPacketEngine {
    tunn: Tunn,
    enc_buf: Box<[u8; PACKET_BUF_SIZE]>,
    dec_buf: Box<[u8; PACKET_BUF_SIZE]>,
    timer_buf: Box<[u8; PACKET_BUF_SIZE]>,
    scratch_buf: Box<[u8; PACKET_BUF_SIZE]>,
    tx_queue: VecDeque<Vec<u8>>,
    local_rx_queue: VecDeque<Vec<u8>>,
    dns_cache: DnsLruCache,
    warp_reserved: Option<[u8; 3]>,
    instagram_optimization: bool,
    ipv4_only: bool,
    node_source: String,
}

impl IosPacketEngine {
    pub fn new(wg_conf: &str) -> Result<Self, CoreError> {
        let cfg = parse_wireguard_config(wg_conf)?;
        let warp_reserved = cfg
            .warp_reserved
            .or_else(|| warp::extract_warp_reserved_from_conf(wg_conf));
        let ipv4_only = !cfg.addresses.iter().any(|a| a.contains(':'));
        let node_source = if warp_reserved.is_some() {
            warp::WARP_SOURCE.to_string()
        } else {
            "wireguard".to_string()
        };
        let tunn = build_boringtun(&cfg);
        Ok(Self {
            tunn,
            enc_buf: Box::new([0u8; PACKET_BUF_SIZE]),
            dec_buf: Box::new([0u8; PACKET_BUF_SIZE]),
            timer_buf: Box::new([0u8; PACKET_BUF_SIZE]),
            scratch_buf: Box::new([0u8; PACKET_BUF_SIZE]),
            tx_queue: VecDeque::with_capacity(8),
            local_rx_queue: VecDeque::with_capacity(8),
            dns_cache: DnsLruCache::new(IOS_DNS_CACHE_CAPACITY),
            warp_reserved,
            instagram_optimization: true,
            ipv4_only,
            node_source,
        })
    }

    pub fn set_instagram_optimization(&mut self, enabled: bool) {
        self.instagram_optimization = enabled;
    }

    /// Serves a cached DNS reply (or instant empty NOERROR for AAAA when Instagram optimization
    /// is enabled) as a complete IPv4/UDP packet without touching the network.
    pub fn lookup_cached_dns_reply(&self, ip_packet: &[u8]) -> Option<Vec<u8>> {
        let dns_query = dns_filter::extract_ipv4_udp_dns_query(ip_packet)?;
        if self.instagram_optimization && dns_filter::is_aaaa_query(dns_query) {
            let reply = dns_filter::build_empty_noerror_aaaa_response(dns_query)?;
            return dns_filter::build_ipv4_udp_dns_reply(ip_packet, &reply);
        }
        let cached = self.dns_cache.get(dns_query)?;
        dns_filter::build_ipv4_udp_dns_reply(ip_packet, &cached)
    }

    /// Records a DNS response embedded in a plaintext IPv4/UDP packet into the bounded iOS cache.
    pub fn record_dns_response(&self, ip_packet: &[u8]) -> bool {
        let Some(dns_resp) = dns_filter::extract_ipv4_udp_dns_response(ip_packet) else {
            return false;
        };
        self.dns_cache.put(dns_resp)
    }

    pub fn dns_cache_len(&self) -> usize {
        self.dns_cache.len()
    }

    pub fn poll_local_reply(&mut self) -> Option<Vec<u8>> {
        self.local_rx_queue.pop_front()
    }

    /// Returns a synthetic ICMPv6 Destination Unreachable, ICMPv4 Port Unreachable, or cached
    /// local DNS reply packet when an outbound packet can be answered immediately without VPN TX.
    pub fn build_local_reject_packet(&self, ip_packet: &[u8]) -> Option<Vec<u8>> {
        if ip_packet.is_empty() {
            return None;
        }
        if let Some(dns_reply) = self.lookup_cached_dns_reply(ip_packet) {
            return Some(dns_reply);
        }
        if !self.instagram_optimization {
            return None;
        }
        if (ip_packet[0] >> 4) == 6 && self.ipv4_only {
            return dns_filter::build_icmpv6_dest_unreachable(ip_packet);
        }
        if dns_filter::is_udp_port_443(ip_packet)
            && dns_filter::should_block_quic_udp443(
                ProtocolKind::WireGuard,
                &self.node_source,
                false,
                self.instagram_optimization,
            )
        {
            return dns_filter::build_icmpv4_port_unreachable(ip_packet);
        }
        None
    }

    pub fn handle_outbound_ip(&mut self, ip_packet: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        if ip_packet.is_empty() {
            return Ok(None);
        }
        if let Some(local_dns_reply) = self.lookup_cached_dns_reply(ip_packet) {
            self.push_local_rx(local_dns_reply);
            return Ok(None);
        }

        let len = ip_packet.len().min(PACKET_BUF_SIZE);
        self.scratch_buf[..len].copy_from_slice(&ip_packet[..len]);
        let pkt = &mut self.scratch_buf[..len];

        if self.instagram_optimization {
            if (pkt[0] >> 4) == 6 && self.ipv4_only {
                return Ok(None);
            }
            if dns_filter::is_udp_port_443(pkt)
                && dns_filter::should_block_quic_udp443(
                    ProtocolKind::WireGuard,
                    &self.node_source,
                    false,
                    self.instagram_optimization,
                )
            {
                return Ok(None);
            }
            let _ = dns_filter::clamp_tcp_syn_mss(pkt, dns_filter::TCP_MSS_CLAMP);
        }

        match self.tunn.encapsulate(pkt, &mut *self.enc_buf) {
            TunnResult::WriteToNetwork(packet) => {
                if let Some(reserved) = self.warp_reserved {
                    let _ = warp::apply_warp_reserved_header(packet, reserved);
                }
                Ok(Some(packet.to_vec()))
            }
            TunnResult::Err(err) => Err(CoreError::Tunnel(format!(
                "wireguard encapsulate error: {err:?}"
            ))),
            TunnResult::Done
            | TunnResult::WriteToTunnelV4(_, _)
            | TunnResult::WriteToTunnelV6(_, _) => Ok(None),
        }
    }

    pub fn handle_inbound_udp(
        &mut self,
        udp_datagram: &[u8],
    ) -> Result<Option<(u8, Vec<u8>)>, CoreError> {
        if udp_datagram.is_empty() {
            return Ok(None);
        }

        let input: &[u8] = if self.warp_reserved.is_some() {
            let len = udp_datagram.len().min(PACKET_BUF_SIZE);
            self.scratch_buf[..len].copy_from_slice(&udp_datagram[..len]);
            let _ = warp::strip_warp_reserved_header(&mut self.scratch_buf[..len]);
            &self.scratch_buf[..len]
        } else {
            udp_datagram
        };

        let reply = match self.tunn.decapsulate(None, input, &mut *self.dec_buf) {
            TunnResult::WriteToTunnelV4(packet, _) => {
                if let Some(dns_resp) = dns_filter::extract_ipv4_udp_dns_response(packet) {
                    self.dns_cache.put(dns_resp);
                }
                return Ok(Some((4, packet.to_vec())));
            }
            TunnResult::WriteToTunnelV6(packet, _) => return Ok(Some((6, packet.to_vec()))),
            TunnResult::WriteToNetwork(packet) => {
                if let Some(reserved) = self.warp_reserved {
                    let _ = warp::apply_warp_reserved_header(packet, reserved);
                }
                packet.to_vec()
            }
            TunnResult::Done => return Ok(None),
            TunnResult::Err(err) => {
                return Err(CoreError::Tunnel(format!(
                    "wireguard decapsulate error: {err:?}"
                )));
            }
        };
        self.push_tx(reply);
        self.drain_pending_tx();
        Ok(None)
    }

    pub fn update_timers(&mut self) -> Option<Vec<u8>> {
        match self.tunn.update_timers(&mut *self.timer_buf) {
            TunnResult::WriteToNetwork(packet) => {
                if let Some(reserved) = self.warp_reserved {
                    let _ = warp::apply_warp_reserved_header(packet, reserved);
                }
                Some(packet.to_vec())
            }
            TunnResult::Done
            | TunnResult::WriteToTunnelV4(_, _)
            | TunnResult::WriteToTunnelV6(_, _)
            | TunnResult::Err(_) => None,
        }
    }

    pub fn peek_tx_len(&self) -> Option<usize> {
        self.tx_queue.front().map(Vec::len)
    }

    pub fn poll_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }

    pub fn memory_status_mb() -> (f32, bool) {
        let rss = current_rss_mb();
        (rss, rss < IOS_EXT_SOFT_WARN_MB)
    }

    fn push_tx(&mut self, packet: Vec<u8>) {
        if self.tx_queue.len() >= MAX_TX_QUEUE_LEN {
            let _ = self.tx_queue.pop_front();
        }
        self.tx_queue.push_back(packet);
    }

    fn push_local_rx(&mut self, packet: Vec<u8>) {
        if self.local_rx_queue.len() >= MAX_LOCAL_RX_QUEUE_LEN {
            let _ = self.local_rx_queue.pop_front();
        }
        self.local_rx_queue.push_back(packet);
    }

    fn drain_pending_tx(&mut self) {
        for _ in 0..MAX_DECAP_DRAIN_ITERS {
            let reply = match self.tunn.decapsulate(None, &[], &mut *self.dec_buf) {
                TunnResult::WriteToNetwork(packet) => {
                    if let Some(reserved) = self.warp_reserved {
                        let _ = warp::apply_warp_reserved_header(packet, reserved);
                    }
                    packet.to_vec()
                }
                TunnResult::Done
                | TunnResult::WriteToTunnelV4(_, _)
                | TunnResult::WriteToTunnelV6(_, _)
                | TunnResult::Err(_) => break,
            };
            self.push_tx(reply);
        }
    }
}

/// Converts IPv4 CIDR entries (e.g. `"192.168.0.0/16"`) or bare IPv4 addresses
/// (e.g. `"10.0.0.1"`) into deduplicated `(address, netmask)` pairs for `NEIPv4Route`.
pub fn parse_excluded_ipv4_routes(entries: &[String]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(pair) = parse_single_ipv4_route(trimmed) else {
            continue;
        };
        if !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

pub fn parse_excluded_ipv4_routes_csv(csv: &str) -> Vec<(String, String)> {
    let entries: Vec<String> = csv
        .split([',', ';', '\n', '\r', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    parse_excluded_ipv4_routes(&entries)
}

fn parse_single_ipv4_route(entry: &str) -> Option<(String, String)> {
    if let Some((ip_str, prefix_str)) = entry.split_once('/') {
        let ip = ip_str.trim().parse::<Ipv4Addr>().ok()?;
        let prefix: u8 = prefix_str.trim().parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask_bits = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - u32::from(prefix))
        };
        let network = Ipv4Addr::from(u32::from(ip) & mask_bits);
        let mask = Ipv4Addr::from(mask_bits);
        Some((network.to_string(), mask.to_string()))
    } else {
        let ip = entry.parse::<Ipv4Addr>().ok()?;
        Some((ip.to_string(), Ipv4Addr::BROADCAST.to_string()))
    }
}

pub fn excluded_routes_json(csv: &str) -> String {
    let routes: Vec<ExcludedRouteJson> = parse_excluded_ipv4_routes_csv(csv)
        .into_iter()
        .map(|(address, mask)| ExcludedRouteJson { address, mask })
        .collect();
    serde_json::to_string(&routes).unwrap_or_else(|_| "[]".to_string())
}

pub fn check_update_json(current_version_code: u32, version_url: Option<&str>) -> String {
    let rt = match get_or_init_ios_runtime() {
        Ok(rt) => rt,
        Err(err) => return serde_json::json!({ "error": err.to_string() }).to_string(),
    };

    let target_url = version_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(updater::resolve_version_json_url);

    match rt.block_on(updater::check_for_update_from_url(
        &target_url,
        current_version_code,
    )) {
        Ok(Some(manifest)) => {
            serde_json::json!({ "available": true, "manifest": manifest }).to_string()
        }
        Ok(None) => serde_json::json!({ "available": false }).to_string(),
        Err(err) => serde_json::json!({ "error": err.to_string() }).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use std::time::Duration;

    use crate::tunnel::{RECONNECT_DELAY, RECONNECT_DELAY_MS};

    fn sample_wg_conf() -> String {
        let priv_b64 = STANDARD.encode([11u8; 32]);
        let pub_b64 = STANDARD.encode([22u8; 32]);
        format!(
            "[Interface]\n\
             PrivateKey = {priv_b64}\n\
             Address = 10.66.0.2/32\n\
             DNS = 1.1.1.1\n\
             MTU = 1280\n\
             \n\
             [Peer]\n\
             PublicKey = {pub_b64}\n\
             Endpoint = 198.51.100.42:51820\n\
             AllowedIPs = 0.0.0.0/0\n\
             PersistentKeepalive = 25\n"
        )
    }

    fn sample_ipv4_packet() -> Vec<u8> {
        // Minimal valid 20-byte IPv4 header (version 4, IHL 5, total length 20).
        vec![
            0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 66, 0, 2,
            1, 1, 1, 1,
        ]
    }

    #[test]
    fn reconnect_delay_is_three_seconds_not_thirty() {
        assert_eq!(RECONNECT_DELAY, Duration::from_secs(3));
        assert_eq!(RECONNECT_DELAY_MS, 3_000);
        assert_ne!(RECONNECT_DELAY, Duration::from_secs(30));
    }

    #[test]
    fn parses_excluded_ipv4_routes_cidr_and_bare_ip() {
        let entries = vec![
            "192.168.0.0/16".to_string(),
            "192.168.1.55/24".to_string(),
            "10.0.0.1".to_string(),
            "10.0.0.1".to_string(),
            "0.0.0.0/0".to_string(),
            "10.0.0.1/33".to_string(),
            "2001:db8::/32".to_string(),
            "not-an-ip".to_string(),
            "   ".to_string(),
        ];

        let parsed = parse_excluded_ipv4_routes(&entries);
        assert_eq!(
            parsed,
            vec![
                ("192.168.0.0".to_string(), "255.255.0.0".to_string()),
                ("192.168.1.0".to_string(), "255.255.255.0".to_string()),
                ("10.0.0.1".to_string(), "255.255.255.255".to_string()),
                ("0.0.0.0".to_string(), "0.0.0.0".to_string()),
            ]
        );
    }

    #[test]
    fn excluded_routes_json_formats_objects() {
        let json = excluded_routes_json("192.168.0.0/16, 10.0.0.1\ninvalid");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value,
            serde_json::json!([
                { "address": "192.168.0.0", "mask": "255.255.0.0" },
                { "address": "10.0.0.1", "mask": "255.255.255.255" }
            ])
        );
    }

    #[test]
    fn ios_engine_creates_encapsulates_and_updates_timers() {
        let mut engine = IosPacketEngine::new(&sample_wg_conf()).unwrap();
        let outbound = engine.handle_outbound_ip(&sample_ipv4_packet()).unwrap();
        assert!(outbound.is_some());
        assert!(!outbound.unwrap().is_empty());

        let _timer_pkt = engine.update_timers();
        assert!(engine.poll_tx().is_none());

        let (rss, under_warn) = IosPacketEngine::memory_status_mb();
        assert!(rss >= 0.0);
        assert_eq!(under_warn, rss < IOS_EXT_SOFT_WARN_MB);
        const { assert!(IOS_EXT_MEMORY_LIMIT_MB > IOS_EXT_SOFT_WARN_MB) };
    }

    #[test]
    fn ios_engine_rejects_invalid_config() {
        assert!(IosPacketEngine::new("[Interface]\nPrivateKey = invalid\n").is_err());
    }

    #[test]
    fn ios_engine_serves_cached_dns_reply_locally() {
        const { assert!(IOS_DNS_CACHE_CAPACITY == 256) };
        let mut engine = IosPacketEngine::new(&sample_wg_conf()).unwrap();

        // Build DNS A response for example.com (TTL 120s, 93.184.216.34) wrapped in IPv4/UDP.
        let mut dns_resp = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        dns_resp.push(7);
        dns_resp.extend_from_slice(b"example");
        dns_resp.push(3);
        dns_resp.extend_from_slice(b"com");
        dns_resp.extend_from_slice(&[
            0x00, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x78, 0x00, 0x04, 93, 184, 216, 34,
        ]);

        let resp_udp_len = (8 + dns_resp.len()) as u16;
        let resp_total_len = 20 + resp_udp_len;
        let mut resp_ip = vec![0u8; usize::from(resp_total_len)];
        resp_ip[0] = 0x45;
        resp_ip[2..4].copy_from_slice(&resp_total_len.to_be_bytes());
        resp_ip[8] = 64;
        resp_ip[9] = 17;
        resp_ip[12..16].copy_from_slice(&[1, 1, 1, 1]);
        resp_ip[16..20].copy_from_slice(&[10, 66, 0, 2]);
        resp_ip[20..22].copy_from_slice(&53u16.to_be_bytes());
        resp_ip[22..24].copy_from_slice(&51000u16.to_be_bytes());
        resp_ip[24..26].copy_from_slice(&resp_udp_len.to_be_bytes());
        resp_ip[28..].copy_from_slice(&dns_resp);

        assert!(engine.record_dns_response(&resp_ip));
        assert_eq!(engine.dns_cache_len(), 1);

        // Query for example.com with new TXID 0xABCD hits cache locally with zero VPN TX.
        let mut dns_query = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        dns_query.push(7);
        dns_query.extend_from_slice(b"example");
        dns_query.push(3);
        dns_query.extend_from_slice(b"com");
        dns_query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);

        let q_udp_len = (8 + dns_query.len()) as u16;
        let q_total_len = 20 + q_udp_len;
        let mut q_ip = vec![0u8; usize::from(q_total_len)];
        q_ip[0] = 0x45;
        q_ip[2..4].copy_from_slice(&q_total_len.to_be_bytes());
        q_ip[8] = 64;
        q_ip[9] = 17;
        q_ip[12..16].copy_from_slice(&[10, 66, 0, 2]);
        q_ip[16..20].copy_from_slice(&[1, 1, 1, 1]);
        q_ip[20..22].copy_from_slice(&51001u16.to_be_bytes());
        q_ip[22..24].copy_from_slice(&53u16.to_be_bytes());
        q_ip[24..26].copy_from_slice(&q_udp_len.to_be_bytes());
        q_ip[28..].copy_from_slice(&dns_query);

        assert!(engine.handle_outbound_ip(&q_ip).unwrap().is_none());
        let local_reply = engine.poll_local_reply().unwrap();
        let reply_dns = dns_filter::extract_ipv4_udp_dns_response(&local_reply).unwrap();
        assert_eq!(&reply_dns[0..2], &[0xAB, 0xCD]);
    }

    #[test]
    fn version_manifest_parses_ios_asset() {
        let sha = "b".repeat(64);
        let raw = format!(
            r#"{{
                "version_code": 30,
                "version_name": "2.0.0",
                "ios": {{
                    "url": "https://pub-blueguard.r2.dev/BlueGuardVPN.ipa",
                    "sha256": "{sha}"
                }}
            }}"#
        );
        let manifest = updater::parse_manifest(&raw).unwrap();
        assert_eq!(manifest.version_code, 30);
        let ios = manifest.ios.unwrap();
        assert_eq!(ios.url, "https://pub-blueguard.r2.dev/BlueGuardVPN.ipa");
        assert_eq!(ios.sha256, sha);
    }
}
