use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::models::ProtocolKind;

pub const MTU_FIXED: u16 = 1280;
pub const TCP_MSS_CLAMP: u16 = 1240;
pub const INSTAGRAM_DOMAINS: &[&str] = &["instagram.com", "cdninstagram.com", "fbcdn.net"];
pub const INSTAGRAM_ANDROID_PKG: &str = "com.instagram.android";
pub const DNS_CACHE_MAX_ENTRIES: usize = 1024;
pub const DNS_CACHE_MIN_TTL_SECS: u64 = 5;
pub const DNS_CACHE_MAX_TTL_SECS: u64 = 3600;

const DNS_HEADER_LEN: usize = 12;
const DNS_PORT: u16 = 53;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CACHE_MAX_PACKET_LEN: usize = 768;
const DNS_MAX_POINTER_JUMPS: usize = 16;
const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const ICMP_HEADER_LEN: usize = 8;
const UDP_HEADER_LEN: usize = 8;
const TCP_MIN_HEADER_LEN: usize = 20;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_ICMPV6: u8 = 58;

/// Returns `true` when `dns_query` is a DNS query packet whose first question asks for `AAAA`.
pub fn is_aaaa_query(dns_query: &[u8]) -> bool {
    let Some((_, qtype)) = parse_first_question(dns_query) else {
        return false;
    };
    let is_response = (dns_query[2] & 0x80) != 0;
    !is_response && qtype == DNS_TYPE_AAAA
}

/// Builds an empty `NOERROR` response for an `AAAA` DNS query so clients immediately
/// fall back to IPv4 without waiting for IPv6 timeouts.
pub fn build_empty_noerror_aaaa_response(dns_query: &[u8]) -> Option<Vec<u8>> {
    if !is_aaaa_query(dns_query) {
        return None;
    }
    let (q_end, _) = parse_first_question(dns_query)?;

    let mut resp = Vec::with_capacity(q_end);
    // Transaction ID
    resp.extend_from_slice(&dns_query[0..2]);
    // QR=1 (response), OPCODE=0, AA=0, TC=0, preserve RD bit from query
    resp.push(0x80 | (dns_query[2] & 0x01));
    // RA=1, Z=0, RCODE=0 (NOERROR)
    resp.push(0x80);
    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Copy original question section verbatim
    resp.extend_from_slice(&dns_query[DNS_HEADER_LEN..q_end]);
    Some(resp)
}

/// Builds an ICMPv6 Destination Unreachable (Type 1, Code 0) packet with a valid
/// IPv6 pseudo-header checksum, capped to `MTU_FIXED` (1280 bytes).
pub fn build_icmpv6_dest_unreachable(ipv6_packet: &[u8]) -> Option<Vec<u8>> {
    if ipv6_packet.len() < IPV6_HEADER_LEN || (ipv6_packet[0] >> 4) != 6 {
        return None;
    }

    let max_quoted = usize::from(MTU_FIXED) - IPV6_HEADER_LEN - ICMP_HEADER_LEN;
    let quoted_len = ipv6_packet.len().min(max_quoted);
    let icmp_len = ICMP_HEADER_LEN + quoted_len;
    let total_len = IPV6_HEADER_LEN + icmp_len;

    let mut out = vec![0u8; total_len];
    // IPv6 header: version 6, traffic class 0, flow label 0
    out[0] = 0x60;
    let payload_len = u16::try_from(icmp_len).ok()?;
    out[4..6].copy_from_slice(&payload_len.to_be_bytes());
    out[6] = IP_PROTO_ICMPV6;
    out[7] = 64;
    // Swap source and destination addresses
    out[8..24].copy_from_slice(&ipv6_packet[24..40]);
    out[24..40].copy_from_slice(&ipv6_packet[8..24]);

    // ICMPv6 Destination Unreachable (Type 1, Code 0, Checksum 0, Unused 0)
    let icmp_start = IPV6_HEADER_LEN;
    out[icmp_start] = 1;
    out[icmp_start + 1] = 0;
    out[icmp_start + ICMP_HEADER_LEN..].copy_from_slice(&ipv6_packet[..quoted_len]);

    let csum = icmpv6_checksum(&out[8..24], &out[24..40], &out[icmp_start..]);
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

/// Builds an ICMPv4 Destination Unreachable - Port Unreachable (Type 3, Code 3) packet
/// quoting the original IPv4 header + 8 bytes of UDP header, with valid IPv4 & ICMP checksums.
pub fn build_icmpv4_port_unreachable(ipv4_udp_packet: &[u8]) -> Option<Vec<u8>> {
    let ihl = ipv4_header_len(ipv4_udp_packet)?;
    if ipv4_udp_packet[9] != IP_PROTO_UDP || ipv4_udp_packet.len() < ihl + UDP_HEADER_LEN {
        return None;
    }

    let quoted_len = ihl + UDP_HEADER_LEN;
    let icmp_len = ICMP_HEADER_LEN + quoted_len;
    let total_len = IPV4_MIN_HEADER_LEN + icmp_len;
    let total_len_u16 = u16::try_from(total_len).ok()?;

    let mut out = vec![0u8; total_len];
    // IPv4 header
    out[0] = 0x45;
    out[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
    out[8] = 64; // TTL
    out[9] = IP_PROTO_ICMP;
    // Swap source and destination addresses
    out[12..16].copy_from_slice(&ipv4_udp_packet[16..20]);
    out[16..20].copy_from_slice(&ipv4_udp_packet[12..16]);

    let ip_csum = internet_checksum(&out[..IPV4_MIN_HEADER_LEN]);
    out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMPv4 Type 3 (Destination Unreachable), Code 3 (Port Unreachable)
    let icmp_start = IPV4_MIN_HEADER_LEN;
    out[icmp_start] = 3;
    out[icmp_start + 1] = 3;
    out[icmp_start + ICMP_HEADER_LEN..].copy_from_slice(&ipv4_udp_packet[..quoted_len]);

    let icmp_csum = internet_checksum(&out[icmp_start..]);
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(out)
}

/// Clamps the TCP SYN MSS option in an IPv4 packet to `max_mss` and updates the TCP checksum
/// incrementally per RFC 1624. Returns `true` if the MSS value was modified.
pub fn clamp_tcp_syn_mss(ip_packet: &mut [u8], max_mss: u16) -> bool {
    let Some(ihl) = ipv4_header_len(ip_packet) else {
        return false;
    };
    if ip_packet[9] != IP_PROTO_TCP || ip_packet.len() < ihl + TCP_MIN_HEADER_LEN {
        return false;
    }

    let flags = ip_packet[ihl + 13];
    if (flags & 0x02) == 0 {
        // Not a SYN segment
        return false;
    }

    let data_offset = usize::from(ip_packet[ihl + 12] >> 4) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || ip_packet.len() < ihl + data_offset {
        return false;
    }

    let mut i = ihl + TCP_MIN_HEADER_LEN;
    let opt_end = ihl + data_offset;
    while i < opt_end {
        let kind = ip_packet[i];
        match kind {
            0 => break, // End of Option List
            1 => {
                i += 1; // NOP
            }
            _ => {
                if i + 1 >= opt_end {
                    return false;
                }
                let opt_len = usize::from(ip_packet[i + 1]);
                if opt_len < 2 || i + opt_len > opt_end {
                    return false;
                }
                if kind == 2 && opt_len == 4 {
                    let old_mss = u16::from_be_bytes([ip_packet[i + 2], ip_packet[i + 3]]);
                    if old_mss > max_mss {
                        ip_packet[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                        let csum_off = ihl + 16;
                        let old_csum =
                            u16::from_be_bytes([ip_packet[csum_off], ip_packet[csum_off + 1]]);
                        let new_csum = rfc1624_update_checksum(old_csum, old_mss, max_mss);
                        ip_packet[csum_off..csum_off + 2].copy_from_slice(&new_csum.to_be_bytes());
                        return true;
                    }
                    return false;
                }
                i += opt_len;
            }
        }
    }

    false
}

/// Returns `true` if `ip_packet` is an IPv4 UDP packet destined for port 443 (QUIC/HTTP3).
pub fn is_udp_port_443(ip_packet: &[u8]) -> bool {
    let Some(ihl) = ipv4_header_len(ip_packet) else {
        return false;
    };
    if ip_packet[9] != IP_PROTO_UDP || ip_packet.len() < ihl + UDP_HEADER_LEN {
        return false;
    }
    let dst_port = u16::from_be_bytes([ip_packet[ihl + 2], ip_packet[ihl + 3]]);
    dst_port == 443
}

/// Decides whether QUIC (UDP:443) should be blocked to force instant HTTP/2 TCP fallback.
/// Returns `false` when disabled, on WARP, or on low-jitter WireGuard.
/// Returns `true` for TCP-based protocols (VLESS/SS/OpenVPN), VPNGate, or high jitter/loss.
pub fn should_block_quic_udp443(
    protocol: ProtocolKind,
    source: &str,
    high_jitter_or_loss: bool,
    instagram_opt_enabled: bool,
) -> bool {
    if !instagram_opt_enabled {
        return false;
    }
    if high_jitter_or_loss {
        return true;
    }
    if source.eq_ignore_ascii_case("cloudflare-warp") {
        return false;
    }
    if source.eq_ignore_ascii_case("vpngate") {
        return true;
    }
    !matches!(protocol, ProtocolKind::WireGuard)
}

pub fn is_instagram_domain(domain: &str) -> bool {
    let target = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    INSTAGRAM_DOMAINS.iter().any(|suffix| {
        target == *suffix
            || target
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Extracts the DNS query payload from a non-fragmented IPv4/UDP packet destined to port 53.
pub fn extract_ipv4_udp_dns_query(ip_packet: &[u8]) -> Option<&[u8]> {
    let (ihl, udp_len) = parse_ipv4_udp_bounds(ip_packet)?;
    let dst_port = u16::from_be_bytes([ip_packet[ihl + 2], ip_packet[ihl + 3]]);
    if dst_port != DNS_PORT {
        return None;
    }
    let dns = &ip_packet[ihl + UDP_HEADER_LEN..ihl + udp_len];
    if dns.len() < DNS_HEADER_LEN || (dns[2] & 0x80) != 0 {
        return None;
    }
    Some(dns)
}

/// Extracts the DNS response payload from a non-fragmented IPv4/UDP packet coming from port 53.
pub fn extract_ipv4_udp_dns_response(ip_packet: &[u8]) -> Option<&[u8]> {
    let (ihl, udp_len) = parse_ipv4_udp_bounds(ip_packet)?;
    let src_port = u16::from_be_bytes([ip_packet[ihl], ip_packet[ihl + 1]]);
    if src_port != DNS_PORT {
        return None;
    }
    let dns = &ip_packet[ihl + UDP_HEADER_LEN..ihl + udp_len];
    if dns.len() < DNS_HEADER_LEN || (dns[2] & 0x80) == 0 {
        return None;
    }
    Some(dns)
}

/// Wraps a wire-format DNS reply into an IPv4/UDP reply packet matching the source/destination
/// addresses and ports of `query_ip_packet`, with valid IPv4 and UDP checksums.
pub fn build_ipv4_udp_dns_reply(query_ip_packet: &[u8], dns_reply: &[u8]) -> Option<Vec<u8>> {
    let ihl = ipv4_header_len(query_ip_packet)?;
    if query_ip_packet[9] != IP_PROTO_UDP || query_ip_packet.len() < ihl + UDP_HEADER_LEN {
        return None;
    }
    if dns_reply.len() < DNS_HEADER_LEN {
        return None;
    }

    let udp_len = UDP_HEADER_LEN.checked_add(dns_reply.len())?;
    let total_len = IPV4_MIN_HEADER_LEN.checked_add(udp_len)?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;
    let total_len_u16 = u16::try_from(total_len).ok()?;

    let mut out = vec![0u8; total_len];
    // IPv4 header
    out[0] = 0x45;
    out[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
    out[8] = 64;
    out[9] = IP_PROTO_UDP;
    // Swap IPv4 source and destination addresses
    out[12..16].copy_from_slice(&query_ip_packet[16..20]);
    out[16..20].copy_from_slice(&query_ip_packet[12..16]);

    let ip_csum = internet_checksum(&out[..IPV4_MIN_HEADER_LEN]);
    out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header with swapped source and destination ports
    let udp_start = IPV4_MIN_HEADER_LEN;
    out[udp_start..udp_start + 2].copy_from_slice(&query_ip_packet[ihl + 2..ihl + 4]);
    out[udp_start + 2..udp_start + 4].copy_from_slice(&query_ip_packet[ihl..ihl + 2]);
    out[udp_start + 4..udp_start + 6].copy_from_slice(&udp_len_u16.to_be_bytes());
    out[udp_start + UDP_HEADER_LEN..].copy_from_slice(dns_reply);

    let udp_csum = udp_ipv4_checksum(&out[12..16], &out[16..20], &out[udp_start..]);
    out[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DnsCacheKey {
    qname_lower: Vec<u8>,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
    last_used: u64,
}

#[derive(Debug)]
struct DnsCacheInner {
    max_entries: usize,
    tick: u64,
    entries: HashMap<DnsCacheKey, DnsCacheEntry>,
}

/// Thread-safe bounded LRU cache for wire-format DNS responses.
///
/// TTL values are clamped to `[5s, 3600s]`. On cache hit, the response transaction ID
/// (`bytes 0..2`) is rewritten to match the incoming DNS query.
#[derive(Debug)]
pub struct DnsLruCache {
    inner: Mutex<DnsCacheInner>,
}

impl Default for DnsLruCache {
    fn default() -> Self {
        Self::new(DNS_CACHE_MAX_ENTRIES)
    }
}

impl DnsLruCache {
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.clamp(1, DNS_CACHE_MAX_ENTRIES);
        Self {
            inner: Mutex::new(DnsCacheInner {
                max_entries: cap,
                tick: 0,
                entries: HashMap::with_capacity(cap.min(64)),
            }),
        }
    }

    fn lock_inner(&self) -> MutexGuard<'_, DnsCacheInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Looks up a cached DNS response for `dns_query` at `Instant::now()` and rewrites
    /// the 2-byte transaction ID to match `dns_query`.
    pub fn get(&self, dns_query: &[u8]) -> Option<Vec<u8>> {
        self.get_at(dns_query, Instant::now())
    }

    /// Deterministic lookup variant using a caller-provided timestamp `now`.
    pub fn get_at(&self, dns_query: &[u8], now: Instant) -> Option<Vec<u8>> {
        if dns_query.len() < DNS_HEADER_LEN || (dns_query[2] & 0x80) != 0 {
            return None;
        }
        let key = parse_dns_question_key(dns_query)?;
        let mut inner = self.lock_inner();

        let expired = inner
            .entries
            .get(&key)
            .is_some_and(|entry| now >= entry.expires_at);
        if expired {
            inner.entries.remove(&key);
            return None;
        }

        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        let entry = inner.entries.get_mut(&key)?;
        entry.last_used = tick;

        let mut reply = entry.response.clone();
        if reply.len() < DNS_HEADER_LEN {
            return None;
        }
        reply[0..2].copy_from_slice(&dns_query[0..2]);
        Some(reply)
    }

    /// Records a wire-format DNS response using its minimum answer RR TTL clamped to `[5s, 3600s]`.
    pub fn put(&self, dns_response: &[u8]) -> bool {
        self.put_at(dns_response, None, Instant::now())
    }

    /// Records a wire-format DNS response with an explicit TTL clamped to `[5s, 3600s]`.
    pub fn put_with_ttl(&self, dns_response: &[u8], ttl: Duration) -> bool {
        self.put_at(dns_response, Some(ttl), Instant::now())
    }

    /// Deterministic insert variant using a caller-provided timestamp `now`.
    pub fn put_at(
        &self,
        dns_response: &[u8],
        ttl_override: Option<Duration>,
        now: Instant,
    ) -> bool {
        if dns_response.len() < DNS_HEADER_LEN || dns_response.len() > DNS_CACHE_MAX_PACKET_LEN {
            return false;
        }
        // Require QR=1 (response), TC=0 (not truncated), RCODE=0 (NOERROR).
        if (dns_response[2] & 0x80) == 0
            || (dns_response[2] & 0x02) != 0
            || (dns_response[3] & 0x0F) != 0
        {
            return false;
        }

        let Some(key) = parse_dns_question_key(dns_response) else {
            return false;
        };

        let raw_ttl = ttl_override.unwrap_or_else(|| {
            let secs = extract_min_answer_ttl_secs(dns_response).unwrap_or(DNS_CACHE_MIN_TTL_SECS);
            Duration::from_secs(secs)
        });
        let clamped_ttl = clamp_dns_ttl(raw_ttl);
        let expires_at = now + clamped_ttl;

        let mut inner = self.lock_inner();
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;

        if !inner.entries.contains_key(&key) && inner.entries.len() >= inner.max_entries {
            inner.entries.retain(|_, entry| now < entry.expires_at);
            if inner.entries.len() >= inner.max_entries {
                if let Some(lru_key) = inner
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(k, _)| k.clone())
                {
                    inner.entries.remove(&lru_key);
                }
            }
        }

        inner.entries.insert(
            key,
            DnsCacheEntry {
                response: dns_response.to_vec(),
                expires_at,
                last_used: tick,
            },
        );
        true
    }

    pub fn len(&self) -> usize {
        self.lock_inner().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock_inner().entries.is_empty()
    }

    pub fn clear(&self) {
        self.lock_inner().entries.clear();
    }
}

fn clamp_dns_ttl(ttl: Duration) -> Duration {
    ttl.clamp(
        Duration::from_secs(DNS_CACHE_MIN_TTL_SECS),
        Duration::from_secs(DNS_CACHE_MAX_TTL_SECS),
    )
}

fn parse_ipv4_udp_bounds(ip_packet: &[u8]) -> Option<(usize, usize)> {
    let ihl = ipv4_header_len(ip_packet)?;
    if ip_packet[9] != IP_PROTO_UDP {
        return None;
    }
    let frag_field = u16::from_be_bytes([ip_packet[6], ip_packet[7]]);
    if (frag_field & 0x3FFF) != 0 {
        return None;
    }
    let ip_total_len = usize::from(u16::from_be_bytes([ip_packet[2], ip_packet[3]]));
    let ip_end = ip_total_len.min(ip_packet.len());
    if ip_total_len < ihl + UDP_HEADER_LEN || ip_end < ihl + UDP_HEADER_LEN {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([ip_packet[ihl + 4], ip_packet[ihl + 5]]));
    if udp_len < UDP_HEADER_LEN || ihl.checked_add(udp_len)? > ip_end {
        return None;
    }
    Some((ihl, udp_len))
}

fn skip_dns_name(packet: &[u8], start: usize) -> Option<usize> {
    let mut idx = start;
    loop {
        if idx >= packet.len() {
            return None;
        }
        let len = packet[idx];
        if len == 0 {
            return Some(idx + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if idx + 1 >= packet.len() {
                return None;
            }
            return Some(idx + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let next = idx.checked_add(1)?.checked_add(usize::from(len))?;
        if next > packet.len() {
            return None;
        }
        idx = next;
    }
}

fn parse_dns_question_key(packet: &[u8]) -> Option<DnsCacheKey> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut qname_lower = Vec::with_capacity(32);
    let mut idx = DNS_HEADER_LEN;
    let mut jumped = false;
    let mut after_name = 0usize;
    let mut jumps = 0usize;

    loop {
        if idx >= packet.len() {
            return None;
        }
        let len = packet[idx];
        if len == 0 {
            if !jumped {
                after_name = idx + 1;
            }
            qname_lower.push(0);
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if idx + 1 >= packet.len() || jumps >= DNS_MAX_POINTER_JUMPS {
                return None;
            }
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(packet[idx + 1]);
            if ptr >= packet.len() {
                return None;
            }
            if !jumped {
                after_name = idx + 2;
                jumped = true;
            }
            idx = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = usize::from(len);
        let label_end = idx.checked_add(1)?.checked_add(label_len)?;
        if label_end > packet.len() || qname_lower.len() + 1 + label_len > 255 {
            return None;
        }
        qname_lower.push(len);
        for &b in &packet[idx + 1..label_end] {
            qname_lower.push(b.to_ascii_lowercase());
        }
        idx = label_end;
    }

    if after_name + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
    let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
    Some(DnsCacheKey {
        qname_lower,
        qtype,
        qclass,
    })
}

fn extract_min_answer_ttl_secs(dns_response: &[u8]) -> Option<u64> {
    if dns_response.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = usize::from(u16::from_be_bytes([dns_response[4], dns_response[5]]));
    let ancount = usize::from(u16::from_be_bytes([dns_response[6], dns_response[7]]));
    if qdcount == 0 || ancount == 0 {
        return None;
    }

    let mut idx = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        idx = skip_dns_name(dns_response, idx)?;
        if idx + 4 > dns_response.len() {
            return None;
        }
        idx += 4;
    }

    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        let Some(after_name) = skip_dns_name(dns_response, idx) else {
            break;
        };
        if after_name + 10 > dns_response.len() {
            break;
        }
        let ttl = u32::from_be_bytes([
            dns_response[after_name + 4],
            dns_response[after_name + 5],
            dns_response[after_name + 6],
            dns_response[after_name + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([
            dns_response[after_name + 8],
            dns_response[after_name + 9],
        ]));
        let Some(next_idx) = after_name
            .checked_add(10)
            .and_then(|v| v.checked_add(rdlen))
        else {
            break;
        };
        if next_idx > dns_response.len() {
            break;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        idx = next_idx;
    }

    min_ttl.map(u64::from)
}

fn ipv4_header_len(packet: &[u8]) -> Option<usize> {
    if packet.len() < IPV4_MIN_HEADER_LEN || (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0F) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || packet.len() < ihl {
        return None;
    }
    Some(ihl)
}

fn parse_first_question(dns_query: &[u8]) -> Option<(usize, u16)> {
    if dns_query.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns_query[4], dns_query[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut idx = DNS_HEADER_LEN;
    loop {
        if idx >= dns_query.len() {
            return None;
        }
        let len = dns_query[idx];
        if len == 0 {
            idx += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if idx + 1 >= dns_query.len() {
                return None;
            }
            idx += 2;
            break;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let step = usize::from(len) + 1;
        if idx + step > dns_query.len() {
            return None;
        }
        idx += step;
    }

    if idx + 4 > dns_query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([dns_query[idx], dns_query[idx + 1]]);
    Some((idx + 4, qtype))
}

fn rfc1624_update_checksum(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let mut sum = u32::from(!old_csum) + u32::from(!old_val) + u32::from(new_val);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_ones_complement(mut acc: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for pair in chunks {
        acc += u32::from(u16::from_be_bytes(*pair));
    }
    if let Some(&last) = remainder.first() {
        acc += u32::from(u16::from_be_bytes([last, 0]));
    }
    acc
}

fn fold_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

fn internet_checksum(data: &[u8]) -> u16 {
    fold_checksum(sum_ones_complement(0, data))
}

fn udp_ipv4_checksum(src: &[u8], dst: &[u8], udp_segment: &[u8]) -> u16 {
    let mut acc = 0u32;
    acc = sum_ones_complement(acc, src);
    acc = sum_ones_complement(acc, dst);
    acc = sum_ones_complement(acc, &[0, IP_PROTO_UDP]);
    acc = sum_ones_complement(acc, &(udp_segment.len() as u16).to_be_bytes());
    acc = sum_ones_complement(acc, udp_segment);
    let csum = fold_checksum(acc);
    if csum == 0 {
        0xFFFF
    } else {
        csum
    }
}

fn icmpv6_checksum(src: &[u8], dst: &[u8], icmp_msg: &[u8]) -> u16 {
    let mut acc = 0u32;
    acc = sum_ones_complement(acc, src);
    acc = sum_ones_complement(acc, dst);
    let len_bytes = (icmp_msg.len() as u32).to_be_bytes();
    acc = sum_ones_complement(acc, &len_bytes);
    let proto_bytes = [0u8, 0u8, 0u8, IP_PROTO_ICMPV6];
    acc = sum_ones_complement(acc, &proto_bytes);
    acc = sum_ones_complement(acc, icmp_msg);
    fold_checksum(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dns_query(id: u16, labels: &[&str], qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in labels {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    fn compute_tcp_checksum(ipv4_pkt: &[u8]) -> u16 {
        let ihl = ipv4_header_len(ipv4_pkt).unwrap();
        let tcp_len = ipv4_pkt.len() - ihl;
        let mut acc = 0u32;
        acc = sum_ones_complement(acc, &ipv4_pkt[12..16]);
        acc = sum_ones_complement(acc, &ipv4_pkt[16..20]);
        acc = sum_ones_complement(acc, &[0, IP_PROTO_TCP]);
        acc = sum_ones_complement(acc, &(tcp_len as u16).to_be_bytes());
        acc = sum_ones_complement(acc, &ipv4_pkt[ihl..]);
        fold_checksum(acc)
    }

    #[test]
    fn aaaa_query_returns_empty_noerror_response() {
        let q = build_dns_query(0xBEEF, &["i", "instagram", "com"], DNS_TYPE_AAAA);
        assert!(is_aaaa_query(&q));

        let resp = build_empty_noerror_aaaa_response(&q).unwrap();
        assert_eq!(&resp[0..2], &[0xBE, 0xEF]);
        assert_eq!(resp[2] & 0x80, 0x80); // QR=1
        assert_eq!(resp[2] & 0x01, 0x01); // RD preserved
        assert_eq!(resp[3] & 0x80, 0x80); // RA=1
        assert_eq!(resp[3] & 0x0F, 0x00); // RCODE=NOERROR
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        assert_eq!(u16::from_be_bytes([resp[8], resp[9]]), 0);
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 0);
        assert_eq!(&resp[12..], &q[12..]);

        let a_query = build_dns_query(0x1234, &["instagram", "com"], 1);
        assert!(!is_aaaa_query(&a_query));
        assert!(build_empty_noerror_aaaa_response(&a_query).is_none());
    }

    #[test]
    fn builds_valid_icmpv6_dest_unreachable() {
        let mut orig = vec![0u8; 1400];
        orig[0] = 0x60;
        orig[6] = IP_PROTO_UDP;
        orig[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        orig[24..40].copy_from_slice(&[0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

        let resp = build_icmpv6_dest_unreachable(&orig).unwrap();
        assert_eq!(resp.len(), usize::from(MTU_FIXED));
        assert_eq!(resp[0] >> 4, 6);
        assert_eq!(resp[6], IP_PROTO_ICMPV6);
        assert_eq!(&resp[8..24], &orig[24..40]);
        assert_eq!(&resp[24..40], &orig[8..24]);
        assert_eq!(resp[40], 1); // Type 1
        assert_eq!(resp[41], 0); // Code 0

        // Verifying checksum over complete ICMPv6 message yields 0.
        assert_eq!(icmpv6_checksum(&resp[8..24], &resp[24..40], &resp[40..]), 0);
    }

    #[test]
    fn builds_valid_icmpv4_port_unreachable() {
        let mut orig = vec![0u8; 48];
        orig[0] = 0x45;
        orig[2..4].copy_from_slice(&48u16.to_be_bytes());
        orig[9] = IP_PROTO_UDP;
        orig[12..16].copy_from_slice(&[10, 66, 0, 2]);
        orig[16..20].copy_from_slice(&[157, 240, 20, 174]);
        // UDP src=51234, dst=443
        orig[20..22].copy_from_slice(&51234u16.to_be_bytes());
        orig[22..24].copy_from_slice(&443u16.to_be_bytes());

        assert!(is_udp_port_443(&orig));

        let resp = build_icmpv4_port_unreachable(&orig).unwrap();
        assert_eq!(resp.len(), 20 + 8 + 28);
        assert_eq!(resp[9], IP_PROTO_ICMP);
        assert_eq!(&resp[12..16], &[157, 240, 20, 174]);
        assert_eq!(&resp[16..20], &[10, 66, 0, 2]);
        assert_eq!(resp[20], 3); // Type 3
        assert_eq!(resp[21], 3); // Code 3
        assert_eq!(&resp[28..56], &orig[..28]);
        assert_eq!(internet_checksum(&resp[..20]), 0);
        assert_eq!(internet_checksum(&resp[20..]), 0);
    }

    #[test]
    fn clamps_tcp_syn_mss_and_preserves_valid_checksum() {
        // 20B IPv4 + 24B TCP (SYN with MSS=1460)
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IP_PROTO_TCP;
        pkt[12..16].copy_from_slice(&[10, 66, 0, 2]);
        pkt[16..20].copy_from_slice(&[157, 240, 20, 174]);
        // TCP header
        pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x60; // data offset = 6 * 4 = 24 bytes
        pkt[33] = 0x02; // SYN flag
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        // MSS option: kind=2, len=4, value=1460
        pkt[40] = 2;
        pkt[41] = 4;
        pkt[42..44].copy_from_slice(&1460u16.to_be_bytes());

        let init_csum = compute_tcp_checksum(&pkt);
        pkt[36..38].copy_from_slice(&init_csum.to_be_bytes());
        assert_eq!(compute_tcp_checksum(&pkt), 0);

        assert!(clamp_tcp_syn_mss(&mut pkt, TCP_MSS_CLAMP));
        assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), TCP_MSS_CLAMP);
        assert_eq!(compute_tcp_checksum(&pkt), 0);

        // Second clamp is a no-op
        assert!(!clamp_tcp_syn_mss(&mut pkt, TCP_MSS_CLAMP));
    }

    #[test]
    fn quic_udp443_policy_matches_protocol_tiers() {
        assert!(!should_block_quic_udp443(
            ProtocolKind::Vless,
            "github-feed",
            true,
            false
        ));
        assert!(!should_block_quic_udp443(
            ProtocolKind::WireGuard,
            "cloudflare-warp",
            false,
            true
        ));
        assert!(!should_block_quic_udp443(
            ProtocolKind::WireGuard,
            "user-import",
            false,
            true
        ));
        assert!(should_block_quic_udp443(
            ProtocolKind::WireGuard,
            "user-import",
            true,
            true
        ));
        assert!(should_block_quic_udp443(
            ProtocolKind::Vless,
            "github-feed",
            false,
            true
        ));
        assert!(should_block_quic_udp443(
            ProtocolKind::Shadowsocks,
            "github-feed",
            false,
            true
        ));
        assert!(should_block_quic_udp443(
            ProtocolKind::OpenVpn,
            "vpngate",
            false,
            true
        ));
        assert!(should_block_quic_udp443(
            ProtocolKind::WireGuard,
            "vpngate",
            false,
            true
        ));
    }

    #[test]
    fn matches_instagram_domains() {
        assert!(is_instagram_domain("instagram.com"));
        assert!(is_instagram_domain("i.instagram.com"));
        assert!(is_instagram_domain("scontent.cdninstagram.com"));
        assert!(is_instagram_domain("video.fbcdn.net."));
        assert!(!is_instagram_domain("notinstagram.com"));
    }

    fn build_dns_a_response(id: u16, labels: &[&str], ttl_secs: u32, ipv4: [u8; 4]) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        pkt.extend_from_slice(&[0, 0, 0, 0]);
        for label in labels {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN

        // Answer RR pointing to question name at offset 12
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&ttl_secs.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
        pkt.extend_from_slice(&ipv4);
        pkt
    }

    fn wrap_ipv4_udp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (UDP_HEADER_LEN + payload.len()) as u16;
        let total_len = (IPV4_MIN_HEADER_LEN + usize::from(udp_len)) as u16;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IP_PROTO_UDP;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let ip_csum = internet_checksum(&pkt[..IPV4_MIN_HEADER_LEN]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let udp_csum = udp_ipv4_checksum(&pkt[12..16], &pkt[16..20], &pkt[20..]);
        pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
        pkt
    }

    #[test]
    fn dns_lru_cache_hit_rewrites_txid_without_network() {
        let cache = DnsLruCache::new(DNS_CACHE_MAX_ENTRIES);
        let ip = [157, 240, 20, 174];
        let original_resp = build_dns_a_response(0x1122, &["instagram", "com"], 120, ip);
        let resp_ip = wrap_ipv4_udp([1, 1, 1, 1], [10, 66, 0, 2], 53, 53000, &original_resp);

        let extracted_resp = extract_ipv4_udp_dns_response(&resp_ip).unwrap();
        assert_eq!(extracted_resp, original_resp.as_slice());
        assert!(cache.put(extracted_resp));

        // Second query with a different TXID and mixed-case QNAME hits cache locally.
        let query = build_dns_query(0xCAFE, &["InStAgRaM", "CoM"], 1);
        let query_ip = wrap_ipv4_udp([10, 66, 0, 2], [1, 1, 1, 1], 53001, 53, &query);
        let extracted_query = extract_ipv4_udp_dns_query(&query_ip).unwrap();
        assert_eq!(extracted_query, query.as_slice());

        let cached_reply = cache.get(extracted_query).unwrap();
        assert_eq!(&cached_reply[0..2], &[0xCA, 0xFE]);
        assert_eq!(&cached_reply[2..], &original_resp[2..]);

        let reply_ip = build_ipv4_udp_dns_reply(&query_ip, &cached_reply).unwrap();
        assert_eq!(internet_checksum(&reply_ip[..20]), 0);
        assert_eq!(&reply_ip[12..16], &[1, 1, 1, 1]);
        assert_eq!(&reply_ip[16..20], &[10, 66, 0, 2]);
        assert_eq!(u16::from_be_bytes([reply_ip[20], reply_ip[21]]), 53);
        assert_eq!(u16::from_be_bytes([reply_ip[22], reply_ip[23]]), 53001);

        // Verify UDP checksum over complete reply packet folds to 0.
        let mut udp_acc = 0u32;
        udp_acc = sum_ones_complement(udp_acc, &reply_ip[12..16]);
        udp_acc = sum_ones_complement(udp_acc, &reply_ip[16..20]);
        udp_acc = sum_ones_complement(udp_acc, &[0, IP_PROTO_UDP]);
        udp_acc = sum_ones_complement(udp_acc, &((reply_ip.len() - 20) as u16).to_be_bytes());
        udp_acc = sum_ones_complement(udp_acc, &reply_ip[20..]);
        assert_eq!(fold_checksum(udp_acc), 0);

        // Malformed / short packets never panic.
        assert!(extract_ipv4_udp_dns_query(&[0x45, 0x00]).is_none());
        assert!(extract_ipv4_udp_dns_response(&[]).is_none());
        assert!(build_ipv4_udp_dns_reply(&[0x45], &cached_reply).is_none());
    }

    #[test]
    fn dns_lru_cache_evicts_expired_ttl_and_lru_capacity() {
        const { assert!(DNS_CACHE_MAX_ENTRIES == 1024) };
        let cache = DnsLruCache::new(2);
        let t0 = Instant::now();

        let resp_a = build_dns_a_response(0x0001, &["a", "example", "com"], 1, [1, 1, 1, 1]);
        let resp_b = build_dns_a_response(0x0002, &["b", "example", "com"], 99_999, [2, 2, 2, 2]);
        let resp_c = build_dns_a_response(0x0003, &["c", "example", "com"], 60, [3, 3, 3, 3]);

        // TTL=1s is clamped up to 5s; TTL=99999s is clamped down to 3600s.
        assert!(cache.put_at(&resp_a, None, t0));
        assert!(cache.put_at(&resp_b, None, t0));
        assert_eq!(cache.len(), 2);

        let q_a = build_dns_query(0xAAAA, &["a", "example", "com"], 1);
        let q_b = build_dns_query(0xBBBB, &["b", "example", "com"], 1);
        let q_c = build_dns_query(0xCCCC, &["c", "example", "com"], 1);

        // At t0 + 4s, entry A is still valid (clamped minimum TTL is 5s) and becomes MRU.
        assert!(cache.get_at(&q_a, t0 + Duration::from_secs(4)).is_some());

        // Inserting C at capacity=2 evicts LRU entry B while keeping MRU entry A.
        assert!(cache.put_at(&resp_c, None, t0 + Duration::from_secs(4)));
        assert_eq!(cache.len(), 2);
        assert!(cache.get_at(&q_b, t0 + Duration::from_secs(4)).is_none());
        assert!(cache.get_at(&q_a, t0 + Duration::from_secs(4)).is_some());
        assert!(cache.get_at(&q_c, t0 + Duration::from_secs(4)).is_some());

        // At t0 + 5s, entry A expires and is evicted on lookup.
        assert!(cache.get_at(&q_a, t0 + Duration::from_secs(5)).is_none());
        assert_eq!(cache.len(), 1);

        // Re-insert B and verify maximum TTL clamping at 3600s.
        assert!(cache.put_at(&resp_b, None, t0 + Duration::from_secs(5)));
        assert!(cache.get_at(&q_b, t0 + Duration::from_secs(3604)).is_some());
        assert!(cache.get_at(&q_b, t0 + Duration::from_secs(3605)).is_none());
    }
}
