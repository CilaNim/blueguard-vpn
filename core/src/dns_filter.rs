use crate::models::ProtocolKind;

pub const MTU_FIXED: u16 = 1280;
pub const TCP_MSS_CLAMP: u16 = 1240;
pub const INSTAGRAM_DOMAINS: &[&str] = &["instagram.com", "cdninstagram.com", "fbcdn.net"];
pub const INSTAGRAM_ANDROID_PKG: &str = "com.instagram.android";

const DNS_HEADER_LEN: usize = 12;
const DNS_TYPE_AAAA: u16 = 28;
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
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        acc += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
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
}
