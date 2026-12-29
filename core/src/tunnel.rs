use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use url::Url;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::db::Database;
use crate::dns_filter::{self, DnsLruCache, DNS_CACHE_MAX_ENTRIES};
use crate::metrics::{current_rss_mb, TrafficCounters};
use crate::models::{
    AppSettings, CoreError, DnsProtocol, ProtocolKind, ServerNode, TunnelSnapshot, TunnelStatus,
};
use crate::warp;

const PACKET_BUF_SIZE: usize = 4096;
const WG_TIMER_INTERVAL_MS: u64 = 250;
const CONNECT_TIMEOUT_SECS: u64 = 5;
const IP_CHECK_TIMEOUT_SECS: u64 = 4;
const DEFAULT_WG_MTU: u16 = 1280;
const QOS_HIGH_CAPACITY: usize = 32;
const QOS_NORMAL_CAPACITY: usize = 64;
const SOCKET_BUF_TIERS: [usize; 3] = [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024];

pub const SLAB_CAPACITY: usize = 128;
pub const SLAB_SLOT_SIZE: usize = PACKET_BUF_SIZE;
pub const UDP_BATCH_SIZE: usize = 16;
pub const DISCONNECT_JOIN_TIMEOUT: Duration = Duration::from_millis(150);
pub const LOSS_THRESHOLD_PCT: f64 = 10.0;
pub const DEGRADATION_WINDOW: Duration = Duration::from_secs(5);
pub const RECONNECT_DELAY_MS: u64 = 3_000;
pub const RECONNECT_DELAY: Duration = Duration::from_secs(3);

// ---------------------------------------------------------------------------
// Zero-Alloc Packet Slab, Smart QoS Queue & Socket Tuning
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlabPacket {
    pub slot: usize,
    pub len: usize,
}

/// Pre-allocated contiguous packet buffer slab (`SLAB_CAPACITY * SLAB_SLOT_SIZE` = 512 KiB)
/// eliminating per-packet heap allocations in the WireGuard data plane hot loop.
#[derive(Debug)]
pub struct PacketSlab {
    storage: Box<[u8]>,
    capacity: usize,
    free_list: Vec<usize>,
    in_use: Vec<bool>,
}

impl Default for PacketSlab {
    fn default() -> Self {
        Self::new(SLAB_CAPACITY)
    }
}

impl PacketSlab {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let storage = vec![0u8; cap * SLAB_SLOT_SIZE].into_boxed_slice();
        let free_list: Vec<usize> = (0..cap).rev().collect();
        Self {
            storage,
            capacity: cap,
            free_list,
            in_use: vec![false; cap],
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn available(&self) -> usize {
        self.free_list.len()
    }

    pub fn alloc(&mut self) -> Option<usize> {
        let idx = self.free_list.pop()?;
        self.in_use[idx] = true;
        Some(idx)
    }

    pub fn release(&mut self, slot: usize) {
        if slot < self.capacity && self.in_use[slot] {
            self.in_use[slot] = false;
            self.free_list.push(slot);
        }
    }

    pub fn slot(&self, slot: usize) -> &[u8] {
        let start = slot * SLAB_SLOT_SIZE;
        &self.storage[start..start + SLAB_SLOT_SIZE]
    }

    pub fn slot_mut(&mut self, slot: usize) -> &mut [u8] {
        let start = slot * SLAB_SLOT_SIZE;
        &mut self.storage[start..start + SLAB_SLOT_SIZE]
    }

    pub fn write_slot(&mut self, data: &[u8]) -> Option<SlabPacket> {
        let slot = self.alloc()?;
        let len = data.len().min(SLAB_SLOT_SIZE);
        self.slot_mut(slot)[..len].copy_from_slice(&data[..len]);
        Some(SlabPacket { slot, len })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QosPriority {
    High,
    Normal,
}

/// Classifies an IPv4/IPv6 packet for the 2-tier QoS transmit queue.
///
/// `High` priority is assigned to:
/// - small packets (`<= 128` bytes),
/// - DNS traffic (UDP/TCP port 53),
/// - TCP control segments (`SYN`, `FIN`, `RST`),
/// - pure TCP `ACK` segments with zero payload,
/// - TLS Handshake / ClientHello records (`0x16 0x03`).
pub fn classify_ip_packet_priority(ip_packet: &[u8]) -> QosPriority {
    if ip_packet.len() <= 128 {
        return QosPriority::High;
    }

    let version = ip_packet[0] >> 4;
    match version {
        4 => classify_ipv4_priority(ip_packet),
        6 => classify_ipv6_priority(ip_packet),
        _ => QosPriority::Normal,
    }
}

fn classify_ipv4_priority(pkt: &[u8]) -> QosPriority {
    if pkt.len() < 20 {
        return QosPriority::High;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return QosPriority::Normal;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let ip_end = total_len.min(pkt.len());
    if ip_end < ihl {
        return QosPriority::Normal;
    }
    classify_transport_priority(pkt[9], &pkt[ihl..ip_end])
}

fn classify_ipv6_priority(pkt: &[u8]) -> QosPriority {
    if pkt.len() < 40 {
        return QosPriority::High;
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let ip_end = 40usize.saturating_add(payload_len).min(pkt.len());
    classify_transport_priority(pkt[6], &pkt[40..ip_end])
}

fn classify_transport_priority(proto: u8, payload: &[u8]) -> QosPriority {
    match proto {
        17 if payload.len() >= 8 => {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            if src_port == 53 || dst_port == 53 {
                QosPriority::High
            } else {
                QosPriority::Normal
            }
        }
        6 if payload.len() >= 20 => {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            if src_port == 53 || dst_port == 53 {
                return QosPriority::High;
            }
            let flags = payload[13];
            // FIN (0x01), SYN (0x02), RST (0x04)
            if (flags & 0x07) != 0 {
                return QosPriority::High;
            }
            let data_offset = usize::from(payload[12] >> 4) * 4;
            if data_offset >= 20 && data_offset <= payload.len() {
                let tcp_payload = &payload[data_offset..];
                // Pure TCP ACK with zero payload
                if (flags & 0x10) != 0 && tcp_payload.is_empty() {
                    return QosPriority::High;
                }
                // TLS Handshake / ClientHello record
                if tcp_payload.len() >= 2 && tcp_payload[0] == 0x16 && tcp_payload[1] == 0x03 {
                    return QosPriority::High;
                }
            }
            QosPriority::Normal
        }
        _ => QosPriority::Normal,
    }
}

/// 2-tier bounded transmit queue with strict high-priority draining and anti-bufferbloat
/// head-drop on the normal bulk queue.
#[derive(Debug)]
pub struct QosTxQueue<T> {
    high: VecDeque<T>,
    normal: VecDeque<T>,
    high_cap: usize,
    normal_cap: usize,
    dropped_normal: u64,
}

impl<T> Default for QosTxQueue<T> {
    fn default() -> Self {
        Self::new(QOS_HIGH_CAPACITY, QOS_NORMAL_CAPACITY)
    }
}

impl<T> QosTxQueue<T> {
    pub fn new(high_cap: usize, normal_cap: usize) -> Self {
        let h_cap = high_cap.max(1);
        let n_cap = normal_cap.max(1);
        Self {
            high: VecDeque::with_capacity(h_cap),
            normal: VecDeque::with_capacity(n_cap),
            high_cap: h_cap,
            normal_cap: n_cap,
            dropped_normal: 0,
        }
    }

    /// Enqueues `item` in its priority tier. When the target tier is full, head-drops the oldest
    /// queued item (anti-bufferbloat) and returns it so callers can recycle slab slots.
    pub fn push(&mut self, priority: QosPriority, item: T) -> Option<T> {
        match priority {
            QosPriority::High => {
                let evicted = if self.high.len() >= self.high_cap {
                    self.high.pop_front()
                } else {
                    None
                };
                self.high.push_back(item);
                evicted
            }
            QosPriority::Normal => {
                let evicted = if self.normal.len() >= self.normal_cap {
                    self.dropped_normal = self.dropped_normal.saturating_add(1);
                    self.normal.pop_front()
                } else {
                    None
                };
                self.normal.push_back(item);
                evicted
            }
        }
    }

    /// Re-queues an unsent item at the front of its tier, preserving transmission order.
    pub fn push_front(&mut self, priority: QosPriority, item: T) -> Option<T> {
        match priority {
            QosPriority::High => {
                let evicted = if self.high.len() >= self.high_cap {
                    self.high.pop_back()
                } else {
                    None
                };
                self.high.push_front(item);
                evicted
            }
            QosPriority::Normal => {
                let evicted = if self.normal.len() >= self.normal_cap {
                    self.dropped_normal = self.dropped_normal.saturating_add(1);
                    self.normal.pop_back()
                } else {
                    None
                };
                self.normal.push_front(item);
                evicted
            }
        }
    }

    /// Pops the next packet, always draining `High` priority before `Normal`.
    pub fn pop(&mut self) -> Option<(QosPriority, T)> {
        if let Some(item) = self.high.pop_front() {
            return Some((QosPriority::High, item));
        }
        self.normal
            .pop_front()
            .map(|item| (QosPriority::Normal, item))
    }

    pub fn pop_normal(&mut self) -> Option<T> {
        let popped = self.normal.pop_front();
        if popped.is_some() {
            self.dropped_normal = self.dropped_normal.saturating_add(1);
        }
        popped
    }

    pub fn len(&self) -> usize {
        self.high.len() + self.normal.len()
    }

    pub fn high_len(&self) -> usize {
        self.high.len()
    }

    pub fn normal_len(&self) -> usize {
        self.normal.len()
    }

    pub fn is_empty(&self) -> bool {
        self.high.is_empty() && self.normal.is_empty()
    }

    pub fn dropped_normal(&self) -> u64 {
        self.dropped_normal
    }
}

/// Tunes UDP socket receive/send buffers with graceful 4 MiB -> 2 MiB -> 1 MiB fallback.
pub fn configure_udp_socket(socket: &UdpSocket) {
    let sock_ref = SockRef::from(socket);
    for size in SOCKET_BUF_TIERS {
        if sock_ref.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in SOCKET_BUF_TIERS {
        if sock_ref.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// Tunes a TCP stream for low-latency VPN transport: `TCP_NODELAY`, 4/2/1 MiB buffer fallback,
/// TCP keepalive (60s idle / 15s interval), and `SO_LINGER(0)` for instant RST teardown.
pub fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    for size in SOCKET_BUF_TIERS {
        if sock_ref.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in SOCKET_BUF_TIERS {
        if sock_ref.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
    let _ = sock_ref.set_linger(Some(Duration::ZERO));
}

/// Receives up to `UDP_BATCH_SIZE` datagrams from a connected UDP socket into `PacketSlab` slots.
/// Uses `recvmmsg(2)` on Linux and Android with an automatic `ENOSYS` fallback.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn try_recv_udp_batch(
    udp: &UdpSocket,
    slab: &mut PacketSlab,
    out_packets: &mut [SlabPacket],
) -> io::Result<usize> {
    use std::os::unix::io::AsRawFd;

    let max_batch = out_packets.len().min(UDP_BATCH_SIZE);
    if max_batch == 0 {
        return Ok(0);
    }

    let mut slots = [0usize; UDP_BATCH_SIZE];
    let mut allocated = 0usize;
    for slot_dst in slots.iter_mut().take(max_batch) {
        if let Some(slot) = slab.alloc() {
            *slot_dst = slot;
            allocated += 1;
        } else {
            break;
        }
    }
    if allocated == 0 {
        return Err(io::Error::other("packet slab exhausted"));
    }

    let mut iovecs: [libc::iovec; UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let base_ptr = slab.storage.as_mut_ptr();

    for (iov, &slot) in iovecs.iter_mut().zip(slots.iter()).take(allocated) {
        // SAFETY: Every `slot` returned by `slab.alloc()` is unique and `< slab.capacity`,
        // so each `[slot * SLAB_SLOT_SIZE .. (slot + 1) * SLAB_SLOT_SIZE]` slice is disjoint.
        let ptr = unsafe { base_ptr.add(slot * SLAB_SLOT_SIZE) };
        *iov = libc::iovec {
            iov_base: ptr.cast::<libc::c_void>(),
            iov_len: SLAB_SLOT_SIZE,
        };
    }

    for (mhdr, iov) in msgs.iter_mut().zip(iovecs.iter_mut()).take(allocated) {
        mhdr.msg_hdr.msg_iov = std::ptr::from_mut(iov);
        mhdr.msg_hdr.msg_iovlen = 1;
    }

    let recv_res = udp.try_io(tokio::io::Interest::READABLE, || {
        let fd = udp.as_raw_fd();
        // SAFETY: `msgs[..allocated]` reference `iovecs[..allocated]` which remain pinned on
        // the stack and point to disjoint writable `SLAB_SLOT_SIZE` buffers in `slab.storage`.
        let rc = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                allocated as libc::c_uint,
                0,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    });

    match recv_res {
        Ok(count) => {
            let received = count.min(allocated);
            for ((dst, mhdr), &slot) in out_packets
                .iter_mut()
                .zip(msgs.iter())
                .zip(slots.iter())
                .take(received)
            {
                let len = (mhdr.msg_len as usize).min(SLAB_SLOT_SIZE);
                *dst = SlabPacket { slot, len };
            }
            for &slot in &slots[received..allocated] {
                slab.release(slot);
            }
            Ok(received)
        }
        Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {
            for &slot in &slots[1..allocated] {
                slab.release(slot);
            }
            let first_slot = slots[0];
            match udp.try_recv(slab.slot_mut(first_slot)) {
                Ok(len) => {
                    out_packets[0] = SlabPacket {
                        slot: first_slot,
                        len,
                    };
                    Ok(1)
                }
                Err(fallback_err) => {
                    slab.release(first_slot);
                    Err(fallback_err)
                }
            }
        }
        Err(err) => {
            for &slot in &slots[..allocated] {
                slab.release(slot);
            }
            Err(err)
        }
    }
}

/// Non-Linux/Android fallback receiving a single datagram into a `PacketSlab` slot.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn try_recv_udp_batch(
    udp: &UdpSocket,
    slab: &mut PacketSlab,
    out_packets: &mut [SlabPacket],
) -> io::Result<usize> {
    if out_packets.is_empty() {
        return Ok(0);
    }
    let slot = slab
        .alloc()
        .ok_or_else(|| io::Error::other("packet slab exhausted"))?;
    match udp.try_recv(slab.slot_mut(slot)) {
        Ok(len) => {
            out_packets[0] = SlabPacket { slot, len };
            Ok(1)
        }
        Err(err) => {
            slab.release(slot);
            Err(err)
        }
    }
}

/// Sends up to `UDP_BATCH_SIZE` datagrams from `PacketSlab` slots over a connected UDP socket.
/// Uses `sendmmsg(2)` on Linux and Android with an automatic `ENOSYS` fallback.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn try_send_udp_batch(
    udp: &UdpSocket,
    slab: &PacketSlab,
    packets: &[SlabPacket],
) -> io::Result<usize> {
    use std::os::unix::io::AsRawFd;

    let count = packets.len().min(UDP_BATCH_SIZE);
    if count == 0 {
        return Ok(0);
    }

    let mut iovecs: [libc::iovec; UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };

    for (iov, pkt) in iovecs.iter_mut().zip(packets.iter()).take(count) {
        let slice = &slab.slot(pkt.slot)[..pkt.len.min(SLAB_SLOT_SIZE)];
        *iov = libc::iovec {
            iov_base: slice.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: slice.len(),
        };
    }

    for (mhdr, iov) in msgs.iter_mut().zip(iovecs.iter_mut()).take(count) {
        mhdr.msg_hdr.msg_iov = std::ptr::from_mut(iov);
        mhdr.msg_hdr.msg_iovlen = 1;
    }

    let send_res = udp.try_io(tokio::io::Interest::WRITABLE, || {
        let fd = udp.as_raw_fd();
        // SAFETY: `msgs[..count]` reference `iovecs[..count]`, each pointing to a valid
        // readable slice inside `slab` for the duration of the `sendmmsg` call.
        let rc = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), count as libc::c_uint, 0) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    });

    match send_res {
        Ok(sent) => Ok(sent.min(count)),
        Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {
            let first = packets[0];
            let slice = &slab.slot(first.slot)[..first.len.min(SLAB_SLOT_SIZE)];
            udp.try_send(slice)?;
            Ok(1)
        }
        Err(err) => Err(err),
    }
}

/// Non-Linux/Android fallback sending a single datagram from a `PacketSlab` slot.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn try_send_udp_batch(
    udp: &UdpSocket,
    slab: &PacketSlab,
    packets: &[SlabPacket],
) -> io::Result<usize> {
    let Some(first) = packets.first() else {
        return Ok(0);
    };
    let slice = &slab.slot(first.slot)[..first.len.min(SLAB_SLOT_SIZE)];
    udp.try_send(slice)?;
    Ok(1)
}

// ---------------------------------------------------------------------------
// Degradation Monitor & Failover Node Selection
// ---------------------------------------------------------------------------

/// Monitors sustained tunnel packet loss and triggers failover once loss remains at or above
/// `LOSS_THRESHOLD_PCT` (10%) continuously for `DEGRADATION_WINDOW` (5 seconds).
#[derive(Debug, Clone)]
pub struct DegradationMonitor {
    loss_threshold_pct: f64,
    window: Duration,
    degraded_since: Option<Instant>,
}

impl Default for DegradationMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl DegradationMonitor {
    pub fn new() -> Self {
        Self {
            loss_threshold_pct: LOSS_THRESHOLD_PCT,
            window: DEGRADATION_WINDOW,
            degraded_since: None,
        }
    }

    pub fn with_thresholds(loss_threshold_pct: f64, window: Duration) -> Self {
        Self {
            loss_threshold_pct,
            window,
            degraded_since: None,
        }
    }

    pub fn record_loss_pct(&mut self, loss_pct: f64) -> bool {
        self.record_loss_pct_at(loss_pct, Instant::now())
    }

    pub fn record_loss_pct_at(&mut self, loss_pct: f64, now: Instant) -> bool {
        if loss_pct >= self.loss_threshold_pct {
            match self.degraded_since {
                Some(since) => now.saturating_duration_since(since) >= self.window,
                None => {
                    self.degraded_since = Some(now);
                    false
                }
            }
        } else {
            self.degraded_since = None;
            false
        }
    }

    pub fn record_counts_at(&mut self, sent: u64, lost: u64, now: Instant) -> bool {
        if sent == 0 {
            return false;
        }
        let loss_pct = (lost.min(sent) as f64 / sent as f64) * 100.0;
        self.record_loss_pct_at(loss_pct, now)
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded_since.is_some()
    }

    pub fn reset(&mut self) {
        self.degraded_since = None;
    }
}

/// Picks the best failover node from `candidates`, excluding `current_node_id`,
/// preferring `media_ready` nodes first and then the lowest measured latency.
pub fn select_next_failover_node(
    candidates: &[ServerNode],
    current_node_id: Option<&str>,
) -> Option<ServerNode> {
    candidates
        .iter()
        .filter(|node| current_node_id != Some(node.id.as_str()))
        .min_by(|a, b| {
            b.media_ready
                .cmp(&a.media_ready)
                .then_with(|| {
                    a.ping_ms
                        .unwrap_or(u32::MAX)
                        .cmp(&b.ping_ms.unwrap_or(u32::MAX))
                })
                .then_with(|| b.is_favorite.cmp(&a.is_favorite))
                .then_with(|| a.id.cmp(&b.id))
        })
        .cloned()
}

pub fn is_dry_run_mode() -> bool {
    std::env::var("BLUEGUARD_DRY_RUN")
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// WireGuard Config & Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WireGuardConfig {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub mtu: u16,
    pub persistent_keepalive: Option<u16>,
    pub warp_reserved: Option<[u8; 3]>,
}

pub fn decode_wg_key_base64(raw: &str) -> Result<[u8; 32], CoreError> {
    let cleaned = raw.trim();
    let decoded = STANDARD
        .decode(cleaned)
        .map_err(|err| CoreError::Parse(format!("invalid WireGuard base64 key: {err}")))?;
    if decoded.len() != 32 {
        return Err(CoreError::Parse(format!(
            "WireGuard key must be 32 bytes, got {}",
            decoded.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn split_csv_field(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn parse_wireguard_config(raw: &str) -> Result<WireGuardConfig, CoreError> {
    let mut section = "";
    let mut private_key: Option<[u8; 32]> = None;
    let mut peer_public_key: Option<[u8; 32]> = None;
    let mut preshared_key: Option<[u8; 32]> = None;
    let mut endpoint: Option<String> = None;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut allowed_ips = Vec::new();
    let mut mtu: u16 = DEFAULT_WG_MTU;
    let mut persistent_keepalive: Option<u16> = Some(25);

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim();
            if name.eq_ignore_ascii_case("Interface") {
                section = "interface";
            } else if name.eq_ignore_ascii_case("Peer") {
                section = "peer";
            } else {
                section = "other";
            }
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key_lc = key.trim().to_ascii_lowercase();
        let val = value.trim();

        match section {
            "interface" => match key_lc.as_str() {
                "privatekey" => private_key = Some(decode_wg_key_base64(val)?),
                "address" => addresses.extend(split_csv_field(val)),
                "dns" => dns.extend(split_csv_field(val)),
                "mtu" => {
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|err| CoreError::Parse(format!("invalid MTU '{val}': {err}")))?;
                    if parsed < 576 {
                        return Err(CoreError::Parse(format!(
                            "MTU {parsed} is below minimum 576"
                        )));
                    }
                    mtu = parsed;
                }
                _ => {}
            },
            "peer" => match key_lc.as_str() {
                "publickey" => peer_public_key = Some(decode_wg_key_base64(val)?),
                "presharedkey" => preshared_key = Some(decode_wg_key_base64(val)?),
                "endpoint" => {
                    if !val.is_empty() {
                        endpoint = Some(val.to_string());
                    }
                }
                "allowedips" => allowed_ips.extend(split_csv_field(val)),
                "persistentkeepalive" => {
                    let parsed = val.parse::<u16>().map_err(|err| {
                        CoreError::Parse(format!("invalid PersistentKeepalive '{val}': {err}"))
                    })?;
                    persistent_keepalive = if parsed == 0 { None } else { Some(parsed) };
                }
                _ => {}
            },
            _ => {}
        }
    }

    let private_key = private_key
        .ok_or_else(|| CoreError::Parse("WireGuard [Interface] missing PrivateKey".to_string()))?;
    let peer_public_key = peer_public_key
        .ok_or_else(|| CoreError::Parse("WireGuard [Peer] missing PublicKey".to_string()))?;
    let endpoint = endpoint
        .ok_or_else(|| CoreError::Parse("WireGuard [Peer] missing Endpoint".to_string()))?;

    if allowed_ips.is_empty() {
        allowed_ips.push("0.0.0.0/0".to_string());
    }

    let warp_reserved = warp::extract_warp_reserved_from_conf(raw);

    Ok(WireGuardConfig {
        private_key,
        peer_public_key,
        preshared_key,
        endpoint,
        addresses,
        dns,
        allowed_ips,
        mtu,
        persistent_keepalive,
        warp_reserved,
    })
}

pub(crate) fn build_boringtun(cfg: &WireGuardConfig) -> Tunn {
    let secret = StaticSecret::from(cfg.private_key);
    let peer_pub = PublicKey::from(cfg.peer_public_key);
    let index: u32 = rand::random();
    Tunn::new(
        secret,
        peer_pub,
        cfg.preshared_key,
        cfg.persistent_keepalive,
        index,
        None,
    )
}

#[cfg(target_os = "linux")]
fn parse_first_ipv4(addresses: &[String]) -> Ipv4Addr {
    for addr in addresses {
        let host_part = addr.split('/').next().unwrap_or(addr).trim();
        if let Ok(ip) = host_part.parse::<Ipv4Addr>() {
            return ip;
        }
    }
    Ipv4Addr::new(10, 66, 0, 2)
}

// ---------------------------------------------------------------------------
// Cross-platform TUN Abstraction
// ---------------------------------------------------------------------------

pub enum TunDevice {
    DryRun,
    #[cfg(target_os = "windows")]
    Wintun {
        session: Arc<wintun::Session>,
        _adapter: Arc<wintun::Adapter>,
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        reader_handle: Option<std::thread::JoinHandle<()>>,
    },
    #[cfg(target_os = "linux")]
    LinuxTun {
        device: tun::AsyncDevice,
    },
    #[cfg(target_os = "android")]
    AndroidFd {
        inner: tokio::io::unix::AsyncFd<std::fs::File>,
    },
}

impl TunDevice {
    pub fn open(
        cfg: &WireGuardConfig,
        android_tun_fd: Option<i32>,
        dry_run: bool,
    ) -> Result<Self, CoreError> {
        if dry_run {
            return Ok(Self::DryRun);
        }

        #[cfg(target_os = "android")]
        {
            let fd = android_tun_fd.ok_or_else(|| {
                CoreError::Tunnel("Android VpnService TUN file descriptor missing".to_string())
            })?;
            if fd < 0 {
                return Err(CoreError::Tunnel(format!("invalid Android TUN fd: {fd}")));
            }
            Self::from_android_fd(fd)
        }

        #[cfg(target_os = "windows")]
        {
            let _ = android_tun_fd;
            Self::open_windows_wintun(cfg)
        }

        #[cfg(target_os = "linux")]
        {
            let _ = android_tun_fd;
            Self::open_linux_tun(cfg)
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "android")))]
        {
            let _ = (cfg, android_tun_fd);
            Err(CoreError::Tunnel(
                "TUN adapter creation is not supported on this platform".to_string(),
            ))
        }
    }

    #[cfg(target_os = "windows")]
    fn open_windows_wintun(cfg: &WireGuardConfig) -> Result<Self, CoreError> {
        let _ = cfg;
        // SAFETY: Loading wintun.dll follows the documented wintun crate contract.
        // Requires wintun.dll beside the executable or in the library search path.
        let wintun_dll = unsafe { wintun::load_from_path("wintun.dll") }.map_err(|err| {
            CoreError::Tunnel(format!(
                "failed to load wintun.dll (ensure wintun.dll is bundled and run elevated): {err}"
            ))
        })?;

        let adapter = wintun::Adapter::open(&wintun_dll, "BlueGuard")
            .or_else(|_| wintun::Adapter::create(&wintun_dll, "BlueGuard", "WireGuard", None))
            .map_err(|err| {
                let msg = err.to_string();
                if msg.to_ascii_lowercase().contains("access")
                    || msg.to_ascii_lowercase().contains("privilege")
                {
                    CoreError::PermissionDenied(format!("Wintun adapter access denied: {msg}"))
                } else {
                    CoreError::Tunnel(format!("failed to create Wintun adapter: {msg}"))
                }
            })?;

        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|err| {
                    CoreError::Tunnel(format!("failed to start Wintun session: {err}"))
                })?,
        );

        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let recv_session = Arc::clone(&session);
        let reader_handle = std::thread::Builder::new()
            .name("blueguard-wintun-rx".to_string())
            .spawn(move || loop {
                match recv_session.receive_blocking() {
                    Ok(packet) => {
                        let bytes = packet.bytes().to_vec();
                        if tx.blocking_send(bytes).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            })
            .map_err(|err| CoreError::Tunnel(format!("failed to spawn Wintun reader: {err}")))?;

        Ok(Self::Wintun {
            session,
            _adapter: adapter,
            rx,
            reader_handle: Some(reader_handle),
        })
    }

    #[cfg(target_os = "linux")]
    fn open_linux_tun(cfg: &WireGuardConfig) -> Result<Self, CoreError> {
        let mut config = tun::Configuration::default();
        let addr = parse_first_ipv4(&cfg.addresses);
        config
            .tun_name("blueguard0")
            .address(addr)
            .netmask((255, 255, 255, 0))
            .mtu(cfg.mtu)
            .up();

        config.platform_config(|platform| {
            platform.ensure_root_privileges(true);
        });

        let device = tun::create_as_async(&config).map_err(|err| {
            let msg = err.to_string();
            if msg.to_ascii_lowercase().contains("permission")
                || msg.to_ascii_lowercase().contains("operation not permitted")
            {
                CoreError::PermissionDenied(format!("Linux TUN permission denied: {msg}"))
            } else {
                CoreError::Tunnel(format!("failed to create Linux TUN device: {msg}"))
            }
        })?;

        Ok(Self::LinuxTun { device })
    }

    #[cfg(target_os = "android")]
    fn from_android_fd(fd: i32) -> Result<Self, CoreError> {
        use std::os::unix::io::FromRawFd;

        // SAFETY: VpnService.Builder.establish().detachFd() transfers fd ownership
        // to the native engine; wrap in File immediately so Drop closes it on any error.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };

        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        let set_rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if set_rc < 0 {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }

        let inner = tokio::io::unix::AsyncFd::new(file).map_err(CoreError::Io)?;
        Ok(Self::AndroidFd { inner })
    }

    pub async fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::DryRun => std::future::pending::<io::Result<usize>>().await,
            #[cfg(target_os = "windows")]
            Self::Wintun { rx, .. } => match rx.recv().await {
                Some(pkt) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok(n)
                }
                None => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "wintun receive channel closed",
                )),
            },
            #[cfg(target_os = "linux")]
            Self::LinuxTun { device } => device.read(buf).await,
            #[cfg(target_os = "android")]
            Self::AndroidFd { inner } => loop {
                let mut guard = inner.readable().await?;
                match guard.try_io(|fd| {
                    use std::os::unix::io::AsRawFd;
                    let raw_fd = fd.get_ref().as_raw_fd();
                    // SAFETY: buf is valid writable memory for buf.len() bytes.
                    let rc = unsafe {
                        libc::read(raw_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len())
                    };
                    if rc < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(rc as usize)
                    }
                }) {
                    Ok(res) => return res,
                    Err(_would_block) => continue,
                }
            },
        }
    }

    pub async fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::DryRun => Ok(()),
            #[cfg(target_os = "windows")]
            Self::Wintun { session, .. } => {
                let size = u16::try_from(packet.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "packet exceeds u16 size")
                })?;
                let mut wt_pkt = session
                    .allocate_send_packet(size)
                    .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;
                wt_pkt.bytes_mut().copy_from_slice(packet);
                session.send_packet(wt_pkt);
                Ok(())
            }
            #[cfg(target_os = "linux")]
            Self::LinuxTun { device } => device.write_all(packet).await,
            #[cfg(target_os = "android")]
            Self::AndroidFd { inner } => {
                let mut written = 0usize;
                while written < packet.len() {
                    let mut guard = inner.writable().await?;
                    let slice = &packet[written..];
                    match guard.try_io(|fd| {
                        use std::os::unix::io::AsRawFd;
                        let raw_fd = fd.get_ref().as_raw_fd();
                        // SAFETY: slice is valid readable memory for slice.len() bytes.
                        let rc = unsafe {
                            libc::write(raw_fd, slice.as_ptr().cast::<libc::c_void>(), slice.len())
                        };
                        if rc < 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(rc as usize)
                        }
                    }) {
                        Ok(Ok(n)) => {
                            if n == 0 {
                                return Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "zero-byte write to Android TUN",
                                ));
                            }
                            written += n;
                        }
                        Ok(Err(err)) => return Err(err),
                        Err(_would_block) => continue,
                    }
                }
                Ok(())
            }
        }
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        if let Self::Wintun {
            session,
            reader_handle,
            ..
        } = self
        {
            let _ = session.shutdown();
            if let Some(handle) = reader_handle.take() {
                let _ = handle.join();
            }
        }
    }
}

struct WireGuardLoopOptions {
    dry_run: bool,
    node_source: String,
    instagram_optimization: bool,
    block_ipv6: bool,
}

fn alloc_tx_slot(slab: &mut PacketSlab, tx_queue: &mut QosTxQueue<SlabPacket>) -> Option<usize> {
    if let Some(slot) = slab.alloc() {
        return Some(slot);
    }
    tx_queue.pop_normal().map(|evicted| evicted.slot)
}

fn enqueue_wg_packet(
    slab: &mut PacketSlab,
    tx_queue: &mut QosTxQueue<SlabPacket>,
    priority: QosPriority,
    packet: &mut [u8],
    warp_reserved: Option<[u8; 3]>,
) {
    if let Some(reserved) = warp_reserved {
        let _ = warp::apply_warp_reserved_header(packet, reserved);
    }
    let Some(slot) = alloc_tx_slot(slab, tx_queue) else {
        return;
    };
    let len = packet.len().min(SLAB_SLOT_SIZE);
    slab.slot_mut(slot)[..len].copy_from_slice(&packet[..len]);
    if let Some(evicted) = tx_queue.push(priority, SlabPacket { slot, len }) {
        slab.release(evicted.slot);
    }
}

async fn run_wireguard_loop(
    cfg: WireGuardConfig,
    mut tun: TunDevice,
    metrics: Arc<TrafficCounters>,
    mut shutdown_rx: watch::Receiver<bool>,
    opts: WireGuardLoopOptions,
) {
    let WireGuardLoopOptions {
        dry_run,
        node_source,
        instagram_optimization,
        block_ipv6,
    } = opts;
    let mut tunn = build_boringtun(&cfg);
    let mut tun_read_buf = Box::new([0u8; PACKET_BUF_SIZE]);
    let mut wg_dec_buf = Box::new([0u8; PACKET_BUF_SIZE]);
    let mut timer_buf = Box::new([0u8; PACKET_BUF_SIZE]);
    let mut slab = PacketSlab::new(SLAB_CAPACITY);
    let mut tx_queue: QosTxQueue<SlabPacket> =
        QosTxQueue::new(QOS_HIGH_CAPACITY, QOS_NORMAL_CAPACITY);
    let dns_cache = DnsLruCache::new(DNS_CACHE_MAX_ENTRIES);
    let mut rx_batch = [SlabPacket::default(); UDP_BATCH_SIZE];
    let mut tx_items = [(QosPriority::Normal, SlabPacket::default()); UDP_BATCH_SIZE];
    let mut tx_pkts = [SlabPacket::default(); UDP_BATCH_SIZE];
    let warp_reserved = cfg.warp_reserved;
    let ipv4_only = block_ipv6 || !cfg.addresses.iter().any(|a| a.contains(':'));
    let block_quic = dns_filter::should_block_quic_udp443(
        ProtocolKind::WireGuard,
        &node_source,
        false,
        instagram_optimization,
    );

    if dry_run {
        let _ = shutdown_rx.changed().await;
        return;
    }

    let peer_addr = match resolve_first_socket_addr(&cfg.endpoint).await {
        Ok(addr) => addr,
        Err(err) => {
            warn!("wireguard endpoint resolution failed: {err}");
            let _ = shutdown_rx.changed().await;
            return;
        }
    };

    let bind_addr = if peer_addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };

    let udp = match UdpSocket::bind(bind_addr).await {
        Ok(sock) => sock,
        Err(err) => {
            warn!("wireguard udp bind failed: {err}");
            let _ = shutdown_rx.changed().await;
            return;
        }
    };
    configure_udp_socket(&udp);
    if let Err(err) = udp.connect(peer_addr).await {
        warn!("wireguard udp connect failed: {err}");
        let _ = shutdown_rx.changed().await;
        return;
    }

    let mut tick = tokio::time::interval(Duration::from_millis(WG_TIMER_INTERVAL_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Kick off initial handshake packet with high QoS priority.
    if let TunnResult::WriteToNetwork(packet) = tunn.update_timers(&mut *timer_buf) {
        enqueue_wg_packet(
            &mut slab,
            &mut tx_queue,
            QosPriority::High,
            packet,
            warp_reserved,
        );
    }

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("wireguard tunnel loop shutting down");
                    break;
                }
            }
            _ = tick.tick() => {
                match tunn.update_timers(&mut *timer_buf) {
                    TunnResult::WriteToNetwork(packet) => {
                        enqueue_wg_packet(
                            &mut slab,
                            &mut tx_queue,
                            QosPriority::High,
                            packet,
                            warp_reserved,
                        );
                    }
                    TunnResult::Err(err) => {
                        debug!("wireguard timer error: {err:?}");
                    }
                    _ => {}
                }
            }
            ready = udp.writable(), if !tx_queue.is_empty() => {
                if let Err(err) = ready {
                    debug!("wireguard udp writable error: {err}");
                    continue;
                }
                let mut popped = 0usize;
                for (item_dst, pkt_dst) in tx_items.iter_mut().zip(tx_pkts.iter_mut()) {
                    if let Some((prio, pkt)) = tx_queue.pop() {
                        *item_dst = (prio, pkt);
                        *pkt_dst = pkt;
                        popped += 1;
                    } else {
                        break;
                    }
                }
                if popped == 0 {
                    continue;
                }
                match try_send_udp_batch(&udp, &slab, &tx_pkts[..popped]) {
                    Ok(sent) => {
                        for pkt in &tx_pkts[..sent] {
                            metrics.add_tx(pkt.len as u64);
                            slab.release(pkt.slot);
                        }
                        for &(prio, pkt) in tx_items[sent..popped].iter().rev() {
                            if let Some(evicted) = tx_queue.push_front(prio, pkt) {
                                slab.release(evicted.slot);
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        for &(prio, pkt) in tx_items[..popped].iter().rev() {
                            if let Some(evicted) = tx_queue.push_front(prio, pkt) {
                                slab.release(evicted.slot);
                            }
                        }
                    }
                    Err(err) => {
                        debug!("wireguard udp send error: {err}");
                        for pkt in &tx_pkts[..popped] {
                            slab.release(pkt.slot);
                        }
                    }
                }
            }
            ready = udp.readable() => {
                if let Err(err) = ready {
                    debug!("wireguard udp readable error: {err}");
                    continue;
                }
                match try_recv_udp_batch(&udp, &mut slab, &mut rx_batch) {
                    Ok(count) => {
                        for pkt_ref in rx_batch.iter().copied().take(count) {
                            metrics.add_rx(pkt_ref.len as u64);
                            let dec_res = {
                                let datagram = &mut slab.slot_mut(pkt_ref.slot)[..pkt_ref.len];
                                if warp_reserved.is_some() {
                                    let _ = warp::strip_warp_reserved_header(datagram);
                                }
                                tunn.decapsulate(Some(peer_addr.ip()), datagram, &mut *wg_dec_buf)
                            };
                            slab.release(pkt_ref.slot);

                            match dec_res {
                                TunnResult::WriteToNetwork(packet) => {
                                    enqueue_wg_packet(
                                        &mut slab,
                                        &mut tx_queue,
                                        QosPriority::High,
                                        packet,
                                        warp_reserved,
                                    );
                                }
                                TunnResult::WriteToTunnelV4(packet, _) => {
                                    if let Some(dns_resp) =
                                        dns_filter::extract_ipv4_udp_dns_response(packet)
                                    {
                                        dns_cache.put(dns_resp);
                                    }
                                    if let Err(err) = tun.write_packet(packet).await {
                                        warn!("tun write failed: {err}");
                                    }
                                }
                                TunnResult::WriteToTunnelV6(packet, _) => {
                                    if let Err(err) = tun.write_packet(packet).await {
                                        warn!("tun write failed: {err}");
                                    }
                                }
                                TunnResult::Err(err) => {
                                    debug!("wireguard decapsulate error: {err:?}");
                                }
                                TunnResult::Done => {}
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => {
                        debug!("wireguard udp recv error: {err}");
                    }
                }
            }
            tun_res = tun.read_packet(&mut *tun_read_buf) => {
                match tun_res {
                    Ok(len) if len > 0 => {
                        let pkt = &mut tun_read_buf[..len];
                        if instagram_optimization {
                            if (pkt[0] >> 4) == 6 && ipv4_only {
                                if let Some(icmp6) =
                                    dns_filter::build_icmpv6_dest_unreachable(pkt)
                                {
                                    if let Err(err) = tun.write_packet(&icmp6).await {
                                        debug!("icmpv6 reject write failed: {err}");
                                    }
                                }
                                continue;
                            }
                            if block_quic && dns_filter::is_udp_port_443(pkt) {
                                if let Some(icmp4) =
                                    dns_filter::build_icmpv4_port_unreachable(pkt)
                                {
                                    if let Err(err) = tun.write_packet(&icmp4).await {
                                        debug!("icmpv4 quic reject write failed: {err}");
                                    }
                                }
                                continue;
                            }
                            let _ = dns_filter::clamp_tcp_syn_mss(pkt, dns_filter::TCP_MSS_CLAMP);
                        }

                        if let Some(dns_query) = dns_filter::extract_ipv4_udp_dns_query(pkt) {
                            if instagram_optimization && dns_filter::is_aaaa_query(dns_query) {
                                if let Some(noerror) =
                                    dns_filter::build_empty_noerror_aaaa_response(dns_query)
                                {
                                    if let Some(reply_ip) =
                                        dns_filter::build_ipv4_udp_dns_reply(pkt, &noerror)
                                    {
                                        if let Err(err) = tun.write_packet(&reply_ip).await {
                                            debug!("local aaaa dns write failed: {err}");
                                        }
                                        continue;
                                    }
                                }
                            }
                            if let Some(cached_dns) = dns_cache.get(dns_query) {
                                if let Some(reply_ip) =
                                    dns_filter::build_ipv4_udp_dns_reply(pkt, &cached_dns)
                                {
                                    if let Err(err) = tun.write_packet(&reply_ip).await {
                                        debug!("local cached dns write failed: {err}");
                                    }
                                    continue;
                                }
                            }
                        }

                        let priority = classify_ip_packet_priority(pkt);
                        let Some(slot) = alloc_tx_slot(&mut slab, &mut tx_queue) else {
                            continue;
                        };
                        let enc_len = match tunn.encapsulate(pkt, slab.slot_mut(slot)) {
                            TunnResult::WriteToNetwork(packet) => {
                                if let Some(reserved) = warp_reserved {
                                    let _ = warp::apply_warp_reserved_header(packet, reserved);
                                }
                                Some(packet.len())
                            }
                            TunnResult::Err(err) => {
                                debug!("wireguard encapsulate error: {err:?}");
                                None
                            }
                            _ => None,
                        };
                        if let Some(enc_len) = enc_len {
                            let item = SlabPacket { slot, len: enc_len };
                            if let Some(evicted) = tx_queue.push(priority, item) {
                                slab.release(evicted.slot);
                            }
                        } else {
                            slab.release(slot);
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!("tun read error: {err}");
                        break;
                    }
                }
            }
        }
    }
}

async fn resolve_first_socket_addr(endpoint: &str) -> Result<SocketAddr, CoreError> {
    let mut addrs = lookup_host(endpoint)
        .await
        .map_err(|err| CoreError::Network(format!("DNS resolve failed for '{endpoint}': {err}")))?;
    addrs
        .next()
        .ok_or_else(|| CoreError::Network(format!("no socket addresses resolved for '{endpoint}'")))
}

// ---------------------------------------------------------------------------
// Fallback Transports: VLESS, Shadowsocks, OpenVPN
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum TransportBackend {
    WireGuard(WireGuardConfig),
    Vless(VlessTransport),
    Shadowsocks(ShadowsocksTransport),
    OpenVpn(OpenVpnTransport),
}

#[derive(Debug, Clone)]
pub struct VlessTransport {
    pub uuid: [u8; 16],
    pub host: String,
    pub port: u16,
    pub sni: Option<String>,
    pub flow: Option<String>,
    pub security: Option<String>,
}

impl VlessTransport {
    pub fn parse_uri(raw: &str) -> Result<Self, CoreError> {
        let trimmed = raw.trim();
        let parsed = Url::parse(trimmed)
            .map_err(|err| CoreError::Parse(format!("invalid vless URI: {err}")))?;
        if !parsed.scheme().eq_ignore_ascii_case("vless") {
            return Err(CoreError::Parse("expected vless:// scheme".to_string()));
        }

        let uuid_str = parsed.username();
        let uuid = parse_uuid_bytes(uuid_str)?;
        let host = parsed
            .host_str()
            .ok_or_else(|| CoreError::Parse("vless URI missing host".to_string()))?
            .to_string();
        let port = parsed.port().unwrap_or(443);

        let mut sni = None;
        let mut flow = None;
        let mut security = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "sni" | "serverName" if !v.is_empty() => sni = Some(v.into_owned()),
                "flow" if !v.is_empty() => flow = Some(v.into_owned()),
                "security" if !v.is_empty() => security = Some(v.into_owned()),
                _ => {}
            }
        }

        Ok(Self {
            uuid,
            host,
            port,
            sni,
            flow,
            security,
        })
    }

    pub fn encode_request_header(&self, target_host: &str, target_port: u16) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64 + target_host.len());
        // VLESS protocol version 0
        buf.push(0x00);
        // 16-byte UUID
        buf.extend_from_slice(&self.uuid);

        // Optional protobuf-encoded addons containing `flow` (field 1, wire type 2)
        if let Some(flow) = self.flow.as_deref().filter(|f| !f.is_empty()) {
            let flow_bytes = flow.as_bytes();
            let addons_len = 2 + flow_bytes.len();
            buf.push(addons_len.min(u8::MAX as usize) as u8);
            buf.push(0x0a); // field 1, length-delimited
            buf.push(flow_bytes.len().min(u8::MAX as usize) as u8);
            buf.extend_from_slice(&flow_bytes[..flow_bytes.len().min(u8::MAX as usize)]);
        } else {
            buf.push(0x00);
        }

        // Command: 0x01 = TCP
        buf.push(0x01);
        // Target port (big-endian)
        buf.extend_from_slice(&target_port.to_be_bytes());
        // Target address (VLESS ATYP: 1=IPv4, 2=domain, 3=IPv6)
        encode_vless_address(&mut buf, target_host);
        buf
    }

    pub async fn connect_and_run(
        &self,
        metrics: Arc<TrafficCounters>,
        mut shutdown_rx: watch::Receiver<bool>,
        dry_run: bool,
    ) -> Result<JoinHandle<()>, CoreError> {
        if dry_run {
            let handle = tokio::spawn(async move {
                let _ = shutdown_rx.changed().await;
            });
            return Ok(handle);
        }

        let target = format_host_port(&self.host, self.port);
        let mut stream = tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            TcpStream::connect(&target),
        )
        .await
        .map_err(|_| CoreError::Timeout(format!("VLESS connect timeout for {target}")))?
        .map_err(|err| CoreError::Network(format!("VLESS connect failed for {target}: {err}")))?;
        configure_tcp_stream(&stream);

        let header = self.encode_request_header("1.1.1.1", 443);
        stream
            .write_all(&header)
            .await
            .map_err(|err| CoreError::Network(format!("VLESS header send failed: {err}")))?;
        metrics.add_tx(header.len() as u64);

        let handle = tokio::spawn(async move {
            let mut rx_buf = Box::new([0u8; PACKET_BUF_SIZE]);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                    read_res = stream.read(&mut *rx_buf) => {
                        match read_res {
                            Ok(0) => break,
                            Ok(n) => metrics.add_rx(n as u64),
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        Ok(handle)
    }
}

fn parse_uuid_bytes(raw: &str) -> Result<[u8; 16], CoreError> {
    let hex_only: String = raw.chars().filter(|c| *c != '-').collect();
    if hex_only.len() != 32 {
        return Err(CoreError::Parse(format!("invalid VLESS UUID: '{raw}'")));
    }
    let decoded = hex::decode(&hex_only)
        .map_err(|err| CoreError::Parse(format!("invalid VLESS UUID hex: {err}")))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn encode_vless_address(buf: &mut Vec<u8>, host: &str) {
    if let Ok(ip4) = host.parse::<Ipv4Addr>() {
        buf.push(0x01);
        buf.extend_from_slice(&ip4.octets());
    } else if let Ok(ip6) = host.parse::<Ipv6Addr>() {
        buf.push(0x03);
        buf.extend_from_slice(&ip6.octets());
    } else {
        let bytes = host.as_bytes();
        let len = bytes.len().min(u8::MAX as usize);
        buf.push(0x02);
        buf.push(len as u8);
        buf.extend_from_slice(&bytes[..len]);
    }
}

#[derive(Debug, Clone)]
pub struct ShadowsocksTransport {
    pub method: String,
    pub password: String,
    pub host: String,
    pub port: u16,
}

impl ShadowsocksTransport {
    pub fn parse_uri(raw: &str) -> Result<Self, CoreError> {
        let trimmed = raw.trim();
        let without_scheme = trimmed
            .strip_prefix("ss://")
            .or_else(|| trimmed.strip_prefix("SS://"))
            .ok_or_else(|| CoreError::Parse("expected ss:// scheme".to_string()))?;

        let without_fragment = without_scheme
            .split('#')
            .next()
            .unwrap_or(without_scheme)
            .split('?')
            .next()
            .unwrap_or(without_scheme);

        if let Some((userinfo, hostport)) = without_fragment.split_once('@') {
            let decoded_userinfo =
                decode_b64_flexible(userinfo).unwrap_or_else(|| userinfo.to_string());
            let (method, password) = decoded_userinfo
                .split_once(':')
                .ok_or_else(|| CoreError::Parse("Shadowsocks userinfo missing ':'".to_string()))?;
            let (host, port) = split_host_port(hostport)?;
            Ok(Self {
                method: method.to_string(),
                password: password.to_string(),
                host,
                port,
            })
        } else {
            let decoded = decode_b64_flexible(without_fragment).ok_or_else(|| {
                CoreError::Parse("invalid legacy base64 Shadowsocks URI".to_string())
            })?;
            let (creds, hostport) = decoded.split_once('@').ok_or_else(|| {
                CoreError::Parse("legacy Shadowsocks URI missing '@'".to_string())
            })?;
            let (method, password) = creds.split_once(':').ok_or_else(|| {
                CoreError::Parse("legacy Shadowsocks URI missing ':'".to_string())
            })?;
            let (host, port) = split_host_port(hostport)?;
            Ok(Self {
                method: method.to_string(),
                password: password.to_string(),
                host,
                port,
            })
        }
    }

    pub fn encode_target_frame(target_host: &str, target_port: u16) -> Vec<u8> {
        let mut buf = Vec::with_capacity(24 + target_host.len());
        if let Ok(ip4) = target_host.parse::<Ipv4Addr>() {
            buf.push(0x01);
            buf.extend_from_slice(&ip4.octets());
        } else if let Ok(ip6) = target_host.parse::<Ipv6Addr>() {
            buf.push(0x04);
            buf.extend_from_slice(&ip6.octets());
        } else {
            let bytes = target_host.as_bytes();
            let len = bytes.len().min(u8::MAX as usize);
            buf.push(0x03);
            buf.push(len as u8);
            buf.extend_from_slice(&bytes[..len]);
        }
        buf.extend_from_slice(&target_port.to_be_bytes());
        buf
    }

    pub async fn connect_and_run(
        &self,
        metrics: Arc<TrafficCounters>,
        mut shutdown_rx: watch::Receiver<bool>,
        dry_run: bool,
    ) -> Result<JoinHandle<()>, CoreError> {
        if dry_run {
            let handle = tokio::spawn(async move {
                let _ = shutdown_rx.changed().await;
            });
            return Ok(handle);
        }

        let target = format_host_port(&self.host, self.port);
        let mut stream = tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            TcpStream::connect(&target),
        )
        .await
        .map_err(|_| CoreError::Timeout(format!("Shadowsocks connect timeout for {target}")))?
        .map_err(|err| {
            CoreError::Network(format!("Shadowsocks connect failed for {target}: {err}"))
        })?;
        configure_tcp_stream(&stream);

        let frame = Self::encode_target_frame("1.1.1.1", 443);
        stream
            .write_all(&frame)
            .await
            .map_err(|err| CoreError::Network(format!("Shadowsocks frame send failed: {err}")))?;
        metrics.add_tx(frame.len() as u64);

        let handle = tokio::spawn(async move {
            let mut rx_buf = Box::new([0u8; PACKET_BUF_SIZE]);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                    read_res = stream.read(&mut *rx_buf) => {
                        match read_res {
                            Ok(0) => break,
                            Ok(n) => metrics.add_rx(n as u64),
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        Ok(handle)
    }
}

fn decode_b64_flexible(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn split_host_port(hostport: &str) -> Result<(String, u16), CoreError> {
    let trimmed = hostport.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| CoreError::Parse(format!("invalid IPv6 host:port '{trimmed}'")))?;
        let port = port_part
            .parse::<u16>()
            .map_err(|err| CoreError::Parse(format!("invalid port '{port_part}': {err}")))?;
        return Ok((host.to_string(), port));
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| CoreError::Parse(format!("missing port in '{trimmed}'")))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|err| CoreError::Parse(format!("invalid port '{port_str}': {err}")))?;
    Ok((host.to_string(), port))
}

#[derive(Debug, Clone)]
pub struct OpenVpnTransport {
    pub host: String,
    pub port: u16,
    pub use_tcp: bool,
}

impl OpenVpnTransport {
    pub fn parse_ovpn(raw: &str) -> Result<Self, CoreError> {
        let mut host: Option<String> = None;
        let mut port: u16 = 1194;
        let mut use_tcp = false;

        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            if parts[0].eq_ignore_ascii_case("proto") && parts.len() >= 2 {
                use_tcp = parts[1].to_ascii_lowercase().starts_with("tcp");
            } else if parts[0].eq_ignore_ascii_case("remote") && parts.len() >= 2 {
                host = Some(parts[1].to_string());
                if parts.len() >= 3 {
                    if let Ok(p) = parts[2].parse::<u16>() {
                        port = p;
                    }
                }
                if parts.len() >= 4 {
                    use_tcp = parts[3].to_ascii_lowercase().starts_with("tcp");
                }
            }
        }

        let host =
            host.ok_or_else(|| CoreError::Parse("OpenVPN config missing remote host".to_string()))?;
        Ok(Self {
            host,
            port,
            use_tcp,
        })
    }

    pub fn build_hard_reset_v2_packet(session_id: u64) -> Vec<u8> {
        // P_CONTROL_HARD_RESET_CLIENT_V2 opcode = 7 (0x38), key_id = 0
        let mut pkt = Vec::with_capacity(14);
        pkt.push(0x38);
        pkt.extend_from_slice(&session_id.to_be_bytes());
        pkt.push(0x00); // ack packet-id array length = 0
        pkt.extend_from_slice(&0u32.to_be_bytes()); // message packet-id = 0
        pkt
    }

    pub async fn connect_and_run(
        &self,
        metrics: Arc<TrafficCounters>,
        mut shutdown_rx: watch::Receiver<bool>,
        dry_run: bool,
    ) -> Result<JoinHandle<()>, CoreError> {
        if dry_run {
            let handle = tokio::spawn(async move {
                let _ = shutdown_rx.changed().await;
            });
            return Ok(handle);
        }

        let endpoint = format_host_port(&self.host, self.port);
        let session_id: u64 = rand::random();
        let init_pkt = Self::build_hard_reset_v2_packet(session_id);

        if self.use_tcp {
            let mut stream = tokio::time::timeout(
                Duration::from_secs(CONNECT_TIMEOUT_SECS),
                TcpStream::connect(&endpoint),
            )
            .await
            .map_err(|_| CoreError::Timeout(format!("OpenVPN TCP timeout for {endpoint}")))?
            .map_err(|err| {
                CoreError::Network(format!("OpenVPN TCP connect failed for {endpoint}: {err}"))
            })?;
            configure_tcp_stream(&stream);

            let len_prefix = (init_pkt.len() as u16).to_be_bytes();
            stream
                .write_all(&len_prefix)
                .await
                .map_err(|err| CoreError::Network(format!("OpenVPN TCP write failed: {err}")))?;
            stream
                .write_all(&init_pkt)
                .await
                .map_err(|err| CoreError::Network(format!("OpenVPN TCP init failed: {err}")))?;
            metrics.add_tx((len_prefix.len() + init_pkt.len()) as u64);

            let handle = tokio::spawn(async move {
                let mut rx_buf = Box::new([0u8; PACKET_BUF_SIZE]);
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                let _ = stream.shutdown().await;
                                break;
                            }
                        }
                        read_res = stream.read(&mut *rx_buf) => {
                            match read_res {
                                Ok(0) => break,
                                Ok(n) => metrics.add_rx(n as u64),
                                Err(_) => break,
                            }
                        }
                    }
                }
            });
            Ok(handle)
        } else {
            let peer_addr = resolve_first_socket_addr(&endpoint).await?;
            let bind_addr = if peer_addr.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            };
            let udp = UdpSocket::bind(bind_addr).await.map_err(CoreError::Io)?;
            configure_udp_socket(&udp);
            let sent = udp
                .send_to(&init_pkt, peer_addr)
                .await
                .map_err(CoreError::Io)?;
            metrics.add_tx(sent as u64);

            let handle = tokio::spawn(async move {
                let mut rx_buf = Box::new([0u8; PACKET_BUF_SIZE]);
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        recv_res = udp.recv_from(&mut *rx_buf) => {
                            match recv_res {
                                Ok((n, _)) => metrics.add_rx(n as u64),
                                Err(_) => break,
                            }
                        }
                    }
                }
            });
            Ok(handle)
        }
    }
}

// ---------------------------------------------------------------------------
// Kill Switch RAII Guard
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct KillSwitchGuard {
    pub active: bool,
    pub block_ipv6: bool,
    pub dry_run: bool,
    pub allowed_endpoints: Vec<String>,
    cleanup_rules: Vec<String>,
}

fn extract_endpoint_host(ep: &str) -> &str {
    let trimmed = ep.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.trim();
        }
    }
    if trimmed.matches(':').count() == 1 {
        if let Some((host, _port)) = trimmed.split_once(':') {
            return host.trim();
        }
    }
    trimmed
}

impl KillSwitchGuard {
    pub fn build_windows_rules(
        allowed_endpoints: &[String],
        block_ipv6: bool,
    ) -> (Vec<Vec<String>>, Vec<String>) {
        let mut apply: Vec<Vec<String>> = Vec::new();
        let mut names: Vec<String> = Vec::new();

        // Allow loopback and local BlueGuard tunnel traffic.
        let allow_lo = "BlueGuard-KS-Allow-Loopback".to_string();
        apply.push(vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            format!("name={allow_lo}"),
            "dir=out".to_string(),
            "action=allow".to_string(),
            "remoteip=127.0.0.1".to_string(),
            "enable=yes".to_string(),
        ]);
        names.push(allow_lo);

        for (idx, ep) in allowed_endpoints.iter().enumerate() {
            let host = extract_endpoint_host(ep);
            if host.is_empty() {
                continue;
            }
            let rule_name = format!("BlueGuard-KS-Allow-Endpoint-{idx}");
            apply.push(vec![
                "advfirewall".to_string(),
                "firewall".to_string(),
                "add".to_string(),
                "rule".to_string(),
                format!("name={rule_name}"),
                "dir=out".to_string(),
                "action=allow".to_string(),
                format!("remoteip={host}"),
                "enable=yes".to_string(),
            ]);
            names.push(rule_name);
        }

        let block_v4 = "BlueGuard-KS-Block-All-V4".to_string();
        apply.push(vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            format!("name={block_v4}"),
            "dir=out".to_string(),
            "action=block".to_string(),
            "remoteip=0.0.0.0-255.255.255.255".to_string(),
            "enable=yes".to_string(),
        ]);
        names.push(block_v4);

        if block_ipv6 {
            let block_v6 = "BlueGuard-KS-Block-IPv6".to_string();
            apply.push(vec![
                "advfirewall".to_string(),
                "firewall".to_string(),
                "add".to_string(),
                "rule".to_string(),
                format!("name={block_v6}"),
                "dir=out".to_string(),
                "action=block".to_string(),
                "remoteip=::/0".to_string(),
                "enable=yes".to_string(),
            ]);
            names.push(block_v6);
        }

        (apply, names)
    }

    pub fn build_linux_nft_ruleset(allowed_endpoints: &[String], block_ipv6: bool) -> String {
        let mut rules = String::from(
            "table inet blueguard {\n  chain output {\n    type filter hook output priority 0; policy drop;\n",
        );
        rules.push_str("    oifname \"lo\" accept\n");
        rules.push_str("    oifname \"blueguard0\" accept\n");
        rules.push_str("    ct state established,related accept\n");

        for ep in allowed_endpoints {
            let host = extract_endpoint_host(ep);
            if let Ok(ip4) = host.parse::<Ipv4Addr>() {
                rules.push_str(&format!("    ip daddr {ip4} accept\n"));
            } else if let Ok(ip6) = host.parse::<Ipv6Addr>() {
                if !block_ipv6 {
                    rules.push_str(&format!("    ip6 daddr {ip6} accept\n"));
                }
            }
        }

        if block_ipv6 {
            rules.push_str("    meta nfproto ipv6 drop\n");
        }
        rules.push_str("  }\n}\n");
        rules
    }

    pub fn activate(
        allowed_endpoints: Vec<String>,
        block_ipv6: bool,
        dry_run: bool,
    ) -> Result<Self, CoreError> {
        let mut guard = Self {
            active: false,
            block_ipv6,
            dry_run,
            allowed_endpoints,
            cleanup_rules: Vec::new(),
        };

        if dry_run {
            let (_, names) = Self::build_windows_rules(&guard.allowed_endpoints, block_ipv6);
            guard.cleanup_rules = names;
            guard.active = true;
            info!(
                "kill switch activated in dry-run mode (block_ipv6={})",
                block_ipv6
            );
            return Ok(guard);
        }

        #[cfg(target_os = "windows")]
        {
            let (apply_cmds, rule_names) =
                Self::build_windows_rules(&guard.allowed_endpoints, block_ipv6);
            for args in &apply_cmds {
                let status = std::process::Command::new("netsh")
                    .args(args)
                    .status()
                    .map_err(|err| CoreError::Tunnel(format!("netsh invocation failed: {err}")))?;
                if !status.success() {
                    guard.cleanup_rules = rule_names;
                    guard.active = true;
                    return Err(CoreError::PermissionDenied(
                        "failed to apply Windows Firewall kill switch rules".to_string(),
                    ));
                }
            }
            guard.cleanup_rules = rule_names;
            guard.active = true;
        }

        #[cfg(target_os = "linux")]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};

            let ruleset = Self::build_linux_nft_ruleset(&guard.allowed_endpoints, block_ipv6);
            let mut child = Command::new("nft")
                .args(["-f", "-"])
                .stdin(Stdio::piped())
                .spawn()
                .map_err(|err| CoreError::Tunnel(format!("nft invocation failed: {err}")))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(ruleset.as_bytes()).map_err(CoreError::Io)?;
            }
            let status = child.wait().map_err(CoreError::Io)?;
            if !status.success() {
                return Err(CoreError::PermissionDenied(
                    "failed to apply nftables kill switch rules".to_string(),
                ));
            }
            guard.cleanup_rules.push("inet blueguard".to_string());
            guard.active = true;
        }

        #[cfg(target_os = "android")]
        {
            // Android enforces always-on blocking via VpnService.Builder settings.
            guard.cleanup_rules.push("vpnservice-blocking".to_string());
            guard.active = true;
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "android")))]
        {
            guard.active = true;
        }

        Ok(guard)
    }

    pub fn deactivate(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;

        if self.dry_run {
            return;
        }

        #[cfg(target_os = "windows")]
        {
            for name in self.cleanup_rules.drain(..) {
                let _ = std::process::Command::new("netsh")
                    .args([
                        "advfirewall",
                        "firewall",
                        "delete",
                        "rule",
                        &format!("name={name}"),
                    ])
                    .status();
            }
        }

        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("nft")
                .args(["delete", "table", "inet", "blueguard"])
                .status();
            self.cleanup_rules.clear();
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            self.cleanup_rules.clear();
        }
    }
}

impl Drop for KillSwitchGuard {
    fn drop(&mut self) {
        self.deactivate();
    }
}

// ---------------------------------------------------------------------------
// DNS Guard (DoH RFC 8484 & DoT TCP:853)
// ---------------------------------------------------------------------------

pub struct DnsGuard;

impl DnsGuard {
    pub fn validate_endpoint(endpoint: &str, protocol: DnsProtocol) -> Result<(), CoreError> {
        let trimmed = endpoint.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Parse(
                "DNS endpoint must not be empty".to_string(),
            ));
        }

        match protocol {
            DnsProtocol::DoH => {
                let parsed = Url::parse(trimmed).map_err(|err| {
                    CoreError::Parse(format!("invalid DoH URL '{trimmed}': {err}"))
                })?;
                if parsed.scheme() != "https" {
                    return Err(CoreError::Parse(format!(
                        "DoH endpoint must use https:// scheme: '{trimmed}'"
                    )));
                }
                if parsed.host_str().is_none() {
                    return Err(CoreError::Parse(format!(
                        "DoH endpoint missing host: '{trimmed}'"
                    )));
                }
                Ok(())
            }
            DnsProtocol::DoT => {
                let stripped = trimmed.strip_prefix("tls://").unwrap_or(trimmed);
                if stripped.contains('/') || stripped.contains(' ') {
                    return Err(CoreError::Parse(format!(
                        "invalid DoT endpoint '{trimmed}'"
                    )));
                }
                if let Some((_host, port_str)) = stripped.rsplit_once(':') {
                    if !stripped.starts_with('[') || stripped.contains("]:") {
                        let port = port_str.parse::<u16>().map_err(|_| {
                            CoreError::Parse(format!("invalid DoT port in '{trimmed}'"))
                        })?;
                        if port == 0 {
                            return Err(CoreError::Parse("DoT port cannot be 0".to_string()));
                        }
                    }
                }
                Ok(())
            }
        }
    }

    pub fn mode_label(settings: &AppSettings) -> String {
        let host = if let Ok(url) = Url::parse(settings.dns_primary.trim()) {
            url.host_str().unwrap_or("custom").to_string()
        } else {
            settings
                .dns_primary
                .trim()
                .strip_prefix("tls://")
                .unwrap_or(settings.dns_primary.trim())
                .to_string()
        };
        format!("{} ({host})", settings.dns_protocol.as_str())
    }

    pub async fn query_doh(endpoint: &str, dns_wire_query: &[u8]) -> Result<Vec<u8>, CoreError> {
        Self::validate_endpoint(endpoint, DnsProtocol::DoH)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(IP_CHECK_TIMEOUT_SECS))
            .build()
            .map_err(|err| CoreError::Network(format!("DoH client build failed: {err}")))?;

        let response = client
            .post(endpoint.trim())
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(dns_wire_query.to_vec())
            .send()
            .await
            .map_err(|err| CoreError::Network(format!("DoH request failed: {err}")))?;

        if !response.status().is_success() {
            return Err(CoreError::Network(format!(
                "DoH server returned HTTP {}",
                response.status()
            )));
        }

        let bytes = response
            .bytes()
            .await
            .map_err(|err| CoreError::Network(format!("DoH response read failed: {err}")))?;
        Ok(bytes.to_vec())
    }

    pub async fn query_dot(endpoint: &str, dns_wire_query: &[u8]) -> Result<Vec<u8>, CoreError> {
        Self::validate_endpoint(endpoint, DnsProtocol::DoT)?;
        let stripped = endpoint
            .trim()
            .strip_prefix("tls://")
            .unwrap_or(endpoint.trim());
        let target =
            if stripped.contains(':') && (!stripped.starts_with('[') || stripped.contains("]:")) {
                stripped.to_string()
            } else {
                format!("{stripped}:853")
            };

        let mut stream = tokio::time::timeout(
            Duration::from_secs(IP_CHECK_TIMEOUT_SECS),
            TcpStream::connect(&target),
        )
        .await
        .map_err(|_| CoreError::Timeout(format!("DoT connect timeout for {target}")))?
        .map_err(|err| CoreError::Network(format!("DoT connect failed for {target}: {err}")))?;

        let len = u16::try_from(dns_wire_query.len())
            .map_err(|_| CoreError::Parse("DNS wire query exceeds 65535 bytes".to_string()))?;
        stream
            .write_all(&len.to_be_bytes())
            .await
            .map_err(CoreError::Io)?;
        stream
            .write_all(dns_wire_query)
            .await
            .map_err(CoreError::Io)?;

        let mut len_buf = [0u8; 2];
        tokio::time::timeout(
            Duration::from_secs(IP_CHECK_TIMEOUT_SECS),
            stream.read_exact(&mut len_buf),
        )
        .await
        .map_err(|_| CoreError::Timeout("DoT response length timeout".to_string()))?
        .map_err(CoreError::Io)?;

        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        tokio::time::timeout(
            Duration::from_secs(IP_CHECK_TIMEOUT_SECS),
            stream.read_exact(&mut resp),
        )
        .await
        .map_err(|_| CoreError::Timeout("DoT response body timeout".to_string()))?
        .map_err(CoreError::Io)?;

        Ok(resp)
    }
}

// ---------------------------------------------------------------------------
// Split Tunneling Filter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct SplitTunnelFilter {
    pub enabled: bool,
    excluded_apps: Vec<String>,
    excluded_domains: Vec<String>,
}

impl SplitTunnelFilter {
    pub fn from_settings(settings: &AppSettings) -> Self {
        let excluded_apps = settings
            .split_excluded_apps
            .iter()
            .map(|a| a.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty())
            .collect();
        let excluded_domains = settings
            .split_excluded_domains
            .iter()
            .map(|d| {
                d.trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .filter(|d| !d.is_empty())
            .collect();

        Self {
            enabled: settings.split_tunneling,
            excluded_apps,
            excluded_domains,
        }
    }

    pub fn should_bypass_domain(&self, domain: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let target = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if target.is_empty() {
            return false;
        }

        self.excluded_domains.iter().any(|rule| {
            if target == *rule {
                return true;
            }
            target
                .strip_suffix(rule.as_str())
                .map(|prefix| prefix.ends_with('.'))
                .unwrap_or(false)
        })
    }

    pub fn should_bypass_app(&self, app_id: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let normalized = app_id.trim().to_ascii_lowercase();
        let basename = normalized
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(normalized.as_str());

        self.excluded_apps
            .iter()
            .any(|rule| rule == &normalized || rule == basename)
    }
}

// ---------------------------------------------------------------------------
// External IP Verification
// ---------------------------------------------------------------------------

pub async fn fetch_external_ip() -> Option<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(IP_CHECK_TIMEOUT_SECS))
        .build()
        .ok()?;

    if let Ok(resp) = client.get("https://api.ipify.org?format=json").send().await {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let Some(ip_str) = val.get("ip").and_then(|v| v.as_str()) {
                    let trimmed = ip_str.trim();
                    if trimmed.parse::<IpAddr>().is_ok() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }

    if let Ok(resp) = client.get("https://ifconfig.me/ip").send().await {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                let trimmed = body.trim();
                if trimmed.parse::<IpAddr>().is_ok() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// TunnelManager
// ---------------------------------------------------------------------------

struct TunnelInner {
    status: TunnelStatus,
    active_server: Option<ServerNode>,
    external_ip: Option<String>,
    connected_at: Option<Instant>,
    kill_switch_active: bool,
    dns_mode: String,
    kill_switch_guard: Option<KillSwitchGuard>,
    split_filter: SplitTunnelFilter,
}

impl Default for TunnelInner {
    fn default() -> Self {
        Self {
            status: TunnelStatus::Disconnected,
            active_server: None,
            external_ip: None,
            connected_at: None,
            kill_switch_active: false,
            dns_mode: "DoH (1.1.1.1)".to_string(),
            kill_switch_guard: None,
            split_filter: SplitTunnelFilter::default(),
        }
    }
}

pub struct TunnelManager {
    db: Arc<Database>,
    state: Arc<Mutex<TunnelInner>>,
    metrics: Arc<TrafficCounters>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    active_flag: Arc<AtomicBool>,
}

#[cfg(target_os = "android")]
struct AndroidFdGuard(Option<i32>);

#[cfg(target_os = "android")]
impl AndroidFdGuard {
    fn new(fd: Option<i32>) -> Self {
        Self(fd.filter(|&v| v >= 0))
    }

    fn take(&mut self) -> Option<i32> {
        self.0.take()
    }
}

#[cfg(target_os = "android")]
impl Drop for AndroidFdGuard {
    fn drop(&mut self) {
        if let Some(fd) = self.0.take() {
            // SAFETY: Unclaimed detached fd from VpnService is closed once on early exit.
            unsafe {
                let _ = libc::close(fd);
            }
        }
    }
}

impl TunnelManager {
    pub fn new(db: Arc<Database>) -> Self {
        Self {
            db,
            state: Arc::new(Mutex::new(TunnelInner::default())),
            metrics: Arc::new(TrafficCounters::new()),
            shutdown_tx: Mutex::new(None),
            worker: Mutex::new(None),
            active_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active_flag.load(Ordering::Acquire)
    }

    pub fn active_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.active_flag)
    }

    pub fn active_server_id(&self) -> Option<String> {
        self.lock_state()
            .active_server
            .as_ref()
            .map(|node| node.id.clone())
    }

    fn lock_state(&self) -> MutexGuard<'_, TunnelInner> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_shutdown(&self) -> MutexGuard<'_, Option<watch::Sender<bool>>> {
        self.shutdown_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_worker(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn parse_backend(node: &ServerNode) -> Result<TransportBackend, CoreError> {
        match node.protocol {
            ProtocolKind::WireGuard => {
                let cfg = parse_wireguard_config(&node.raw_config)?;
                Ok(TransportBackend::WireGuard(cfg))
            }
            ProtocolKind::Vless => {
                let vless = VlessTransport::parse_uri(&node.raw_config)?;
                Ok(TransportBackend::Vless(vless))
            }
            ProtocolKind::Shadowsocks => {
                let ss = ShadowsocksTransport::parse_uri(&node.raw_config)?;
                Ok(TransportBackend::Shadowsocks(ss))
            }
            ProtocolKind::OpenVpn => {
                let ovpn = OpenVpnTransport::parse_ovpn(&node.raw_config)?;
                Ok(TransportBackend::OpenVpn(ovpn))
            }
        }
    }

    pub async fn connect(
        &self,
        node: ServerNode,
        settings: AppSettings,
        android_tun_fd: Option<i32>,
    ) -> Result<TunnelSnapshot, CoreError> {
        #[cfg(target_os = "android")]
        let mut android_fd_guard = AndroidFdGuard::new(android_tun_fd);
        #[cfg(not(target_os = "android"))]
        let _ = android_tun_fd;

        // Ensure any previous session is cleanly terminated first.
        let _ = self.disconnect().await?;

        let dry_run = is_dry_run_mode();
        let dns_mode = DnsGuard::mode_label(&settings);
        DnsGuard::validate_endpoint(&settings.dns_primary, settings.dns_protocol)?;

        let backend = Self::parse_backend(&node)?;
        let split_filter = SplitTunnelFilter::from_settings(&settings);

        self.active_flag.store(true, Ordering::Release);
        self.metrics.reset();
        {
            let mut inner = self.lock_state();
            inner.status = TunnelStatus::Connecting;
            inner.active_server = Some(node.clone());
            inner.external_ip = None;
            inner.connected_at = None;
            inner.dns_mode = dns_mode.clone();
            inner.split_filter = split_filter;
        }

        let ks_guard = if settings.kill_switch {
            let endpoint = match &backend {
                TransportBackend::WireGuard(cfg) => cfg.endpoint.clone(),
                TransportBackend::Vless(v) => format_host_port(&v.host, v.port),
                TransportBackend::Shadowsocks(s) => format_host_port(&s.host, s.port),
                TransportBackend::OpenVpn(o) => format_host_port(&o.host, o.port),
            };
            match KillSwitchGuard::activate(vec![endpoint], settings.block_ipv6, dry_run) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    self.record_error(&err);
                    return Err(err);
                }
            }
        } else {
            None
        };

        let (tx, rx) = watch::channel(false);
        let handle_result: Result<JoinHandle<()>, CoreError> = match backend {
            TransportBackend::WireGuard(cfg) => {
                #[cfg(target_os = "android")]
                let tun_fd_for_open = if dry_run {
                    None
                } else {
                    android_fd_guard.take()
                };
                #[cfg(not(target_os = "android"))]
                let tun_fd_for_open = android_tun_fd;

                let tun = match TunDevice::open(&cfg, tun_fd_for_open, dry_run) {
                    Ok(dev) => dev,
                    Err(err) => {
                        self.record_error(&err);
                        return Err(err);
                    }
                };
                let metrics = Arc::clone(&self.metrics);
                Ok(tokio::spawn(run_wireguard_loop(
                    cfg,
                    tun,
                    metrics,
                    rx,
                    WireGuardLoopOptions {
                        dry_run,
                        node_source: node.source.clone(),
                        instagram_optimization: settings.instagram_optimization,
                        block_ipv6: settings.block_ipv6,
                    },
                )))
            }
            TransportBackend::Vless(vless) => {
                vless
                    .connect_and_run(Arc::clone(&self.metrics), rx, dry_run)
                    .await
            }
            TransportBackend::Shadowsocks(ss) => {
                ss.connect_and_run(Arc::clone(&self.metrics), rx, dry_run)
                    .await
            }
            TransportBackend::OpenVpn(ovpn) => {
                ovpn.connect_and_run(Arc::clone(&self.metrics), rx, dry_run)
                    .await
            }
        };

        let handle = match handle_result {
            Ok(h) => h,
            Err(err) => {
                // `ks_guard` is automatically dropped here, removing firewall rules.
                drop(ks_guard);
                self.record_error(&err);
                return Err(err);
            }
        };

        *self.lock_shutdown() = Some(tx);
        *self.lock_worker() = Some(handle);

        let ext_ip = if dry_run {
            None
        } else {
            fetch_external_ip().await
        };

        {
            let mut inner = self.lock_state();
            inner.status = TunnelStatus::Connected;
            inner.active_server = Some(node.clone());
            inner.external_ip = ext_ip;
            inner.connected_at = Some(Instant::now());
            inner.kill_switch_active = ks_guard.as_ref().map(|g| g.active).unwrap_or(false);
            inner.kill_switch_guard = ks_guard;
            inner.dns_mode = dns_mode;
        }

        let _ = self.db.append_log(
            "INFO",
            "blueguard::tunnel",
            &format!(
                "connected to {} ({}, kill_switch={})",
                node.name,
                node.protocol.as_str(),
                settings.kill_switch
            ),
        );

        Ok(self.snapshot())
    }

    fn record_error(&self, err: &CoreError) {
        self.active_flag.store(false, Ordering::Release);
        let mut inner = self.lock_state();
        inner.status = TunnelStatus::Error(err.to_string());
        inner.connected_at = None;
        inner.kill_switch_active = false;
        inner.kill_switch_guard = None;
        let _ = self
            .db
            .append_log("ERROR", "blueguard::tunnel", &err.to_string());
    }

    pub async fn disconnect(&self) -> Result<TunnelSnapshot, CoreError> {
        let tx = self.lock_shutdown().take();
        if let Some(sender) = tx {
            let _ = sender.send(true);
        }

        let handle = self.lock_worker().take();
        if let Some(h) = handle {
            let abort_handle = h.abort_handle();
            if tokio::time::timeout(DISCONNECT_JOIN_TIMEOUT, h)
                .await
                .is_err()
            {
                abort_handle.abort();
            }
        }

        {
            let mut inner = self.lock_state();
            if let Some(mut guard) = inner.kill_switch_guard.take() {
                guard.deactivate();
            }
            inner.status = TunnelStatus::Disconnected;
            inner.active_server = None;
            inner.external_ip = None;
            inner.connected_at = None;
            inner.kill_switch_active = false;
        }

        self.active_flag.store(false, Ordering::Release);
        self.metrics.reset();
        Ok(self.snapshot())
    }

    pub fn should_bypass_domain(&self, domain: &str) -> bool {
        self.lock_state().split_filter.should_bypass_domain(domain)
    }

    pub fn should_bypass_app(&self, app_id: &str) -> bool {
        self.lock_state().split_filter.should_bypass_app(app_id)
    }

    pub fn snapshot(&self) -> TunnelSnapshot {
        let (tx_bps, rx_bps, tx_total_bytes, rx_total_bytes) = self.metrics.snapshot_rates();
        let inner = self.lock_state();
        let uptime_secs = inner
            .connected_at
            .map(|started| started.elapsed().as_secs())
            .unwrap_or(0);

        TunnelSnapshot {
            status: inner.status.clone(),
            active_server: inner.active_server.clone(),
            external_ip: inner.external_ip.clone(),
            ram_mb: current_rss_mb(),
            tx_bps,
            rx_bps,
            tx_total_bytes,
            rx_total_bytes,
            uptime_secs,
            kill_switch_active: inner.kill_switch_active,
            dns_mode: inner.dns_mode.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn sample_wg_conf() -> String {
        let priv_b64 = STANDARD.encode([1u8; 32]);
        let pub_b64 = STANDARD.encode([2u8; 32]);
        let psk_b64 = STANDARD.encode([3u8; 32]);
        format!(
            "[Interface]\nPrivateKey = {priv_b64}\nAddress = 172.16.0.2/32, fd01::2/128\nDNS = 1.1.1.1\nMTU = 1360\n\n[Peer]\nPublicKey = {pub_b64}\nPresharedKey = {psk_b64}\nEndpoint = 198.51.100.10:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        )
    }

    #[test]
    fn reconnect_delay_is_three_seconds() {
        assert_eq!(RECONNECT_DELAY, Duration::from_secs(3));
        assert_eq!(RECONNECT_DELAY_MS, 3_000);
        assert_eq!(RECONNECT_DELAY.as_millis(), u128::from(RECONNECT_DELAY_MS));
        assert_ne!(RECONNECT_DELAY, Duration::from_secs(30));
    }

    #[test]
    fn parses_wireguard_conf_and_decodes_keys() {
        let cfg = parse_wireguard_config(&sample_wg_conf()).unwrap();
        assert_eq!(cfg.private_key, [1u8; 32]);
        assert_eq!(cfg.peer_public_key, [2u8; 32]);
        assert_eq!(cfg.preshared_key, Some([3u8; 32]));
        assert_eq!(cfg.endpoint, "198.51.100.10:51820");
        assert_eq!(cfg.mtu, 1360);
        assert_eq!(cfg.persistent_keepalive, Some(25));
        assert_eq!(cfg.addresses.len(), 2);
        assert_eq!(cfg.allowed_ips.len(), 2);
    }

    #[test]
    fn rejects_invalid_wireguard_key_length() {
        let bad = STANDARD.encode([7u8; 16]);
        assert!(matches!(
            decode_wg_key_base64(&bad),
            Err(CoreError::Parse(_))
        ));
    }

    #[test]
    fn kill_switch_generates_windows_and_linux_rules() {
        let endpoints = vec!["198.51.100.10:51820".to_string()];

        let (win_cmds, win_names) = KillSwitchGuard::build_windows_rules(&endpoints, true);
        assert!(win_cmds.len() >= 4);
        assert!(win_names.iter().any(|n| n.contains("Block-IPv6")));
        assert!(win_names.iter().any(|n| n.contains("Allow-Endpoint-0")));

        let (_, win_names_no_v6) = KillSwitchGuard::build_windows_rules(&endpoints, false);
        assert!(!win_names_no_v6.iter().any(|n| n.contains("Block-IPv6")));

        let nft = KillSwitchGuard::build_linux_nft_ruleset(&endpoints, true);
        assert!(nft.contains("table inet blueguard"));
        assert!(nft.contains("policy drop;"));
        assert!(nft.contains("ip daddr 198.51.100.10 accept"));
        assert!(nft.contains("meta nfproto ipv6 drop"));

        let v6_endpoints = vec!["[2001:db8::1]:51820".to_string()];
        let nft_v6 = KillSwitchGuard::build_linux_nft_ruleset(&v6_endpoints, false);
        assert!(nft_v6.contains("ip6 daddr 2001:db8::1 accept"));
    }

    #[test]
    fn split_tunnel_filter_matches_domains_and_apps() {
        let mut settings = AppSettings {
            split_tunneling: true,
            split_excluded_domains: vec!["example.com".to_string(), ".lan".to_string()],
            split_excluded_apps: vec!["Steam.exe".to_string(), "org.example.app".to_string()],
            ..AppSettings::default()
        };

        let filter = SplitTunnelFilter::from_settings(&settings);
        assert!(filter.should_bypass_domain("example.com"));
        assert!(filter.should_bypass_domain("sub.example.com"));
        assert!(!filter.should_bypass_domain("notexample.com"));
        assert!(filter.should_bypass_domain("router.lan"));

        assert!(filter.should_bypass_app("C:\\Games\\steam.exe"));
        assert!(filter.should_bypass_app("org.example.app"));
        assert!(!filter.should_bypass_app("firefox.exe"));

        settings.split_tunneling = false;
        let disabled = SplitTunnelFilter::from_settings(&settings);
        assert!(!disabled.should_bypass_domain("example.com"));
        assert!(!disabled.should_bypass_app("steam.exe"));
    }

    #[test]
    fn dns_guard_validates_doh_and_dot() {
        assert!(DnsGuard::validate_endpoint("https://1.1.1.1/dns-query", DnsProtocol::DoH).is_ok());
        assert!(DnsGuard::validate_endpoint("http://1.1.1.1/dns-query", DnsProtocol::DoH).is_err());
        assert!(DnsGuard::validate_endpoint("1.1.1.1:853", DnsProtocol::DoT).is_ok());
        assert!(DnsGuard::validate_endpoint("dns.quad9.net", DnsProtocol::DoT).is_ok());
        assert!(DnsGuard::validate_endpoint("dns.quad9.net:0", DnsProtocol::DoT).is_err());
        assert!(DnsGuard::validate_endpoint("", DnsProtocol::DoH).is_err());
    }

    #[test]
    fn vless_header_encoding_matches_v0_layout() {
        let uri = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@vpn.example.com:443?sni=cdn.example.com&flow=xtls-rprx-vision#Node1";
        let vless = VlessTransport::parse_uri(uri).unwrap();
        assert_eq!(vless.host, "vpn.example.com");
        assert_eq!(vless.port, 443);
        assert_eq!(vless.sni.as_deref(), Some("cdn.example.com"));
        assert_eq!(vless.flow.as_deref(), Some("xtls-rprx-vision"));

        let hdr = vless.encode_request_header("1.1.1.1", 443);
        assert_eq!(hdr[0], 0x00);
        assert_eq!(
            &hdr[1..17],
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
        let addons_len = hdr[17] as usize;
        assert_eq!(addons_len, 2 + "xtls-rprx-vision".len());
        let after_addons = 18 + addons_len;
        assert_eq!(hdr[after_addons], 0x01); // TCP
        assert_eq!(
            &hdr[after_addons + 1..after_addons + 3],
            &443u16.to_be_bytes()
        );
        assert_eq!(hdr[after_addons + 3], 0x01); // IPv4
        assert_eq!(&hdr[after_addons + 4..after_addons + 8], &[1, 1, 1, 1]);
    }

    #[test]
    fn shadowsocks_and_openvpn_parsers() {
        let userinfo = URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:secret");
        let sip002 = format!("ss://{userinfo}@198.51.100.5:8388#DE");
        let ss = ShadowsocksTransport::parse_uri(&sip002).unwrap();
        assert_eq!(ss.method, "chacha20-ietf-poly1305");
        assert_eq!(ss.password, "secret");
        assert_eq!(ss.host, "198.51.100.5");
        assert_eq!(ss.port, 8388);

        let legacy_payload = URL_SAFE_NO_PAD.encode("aes-256-gcm:pass123@203.0.113.9:9000");
        let legacy = format!("ss://{legacy_payload}#JP");
        let ss2 = ShadowsocksTransport::parse_uri(&legacy).unwrap();
        assert_eq!(ss2.method, "aes-256-gcm");
        assert_eq!(ss2.host, "203.0.113.9");
        assert_eq!(ss2.port, 9000);

        let ovpn =
            OpenVpnTransport::parse_ovpn("client\nproto tcp-client\nremote 192.0.2.55 443\n")
                .unwrap();
        assert_eq!(ovpn.host, "192.0.2.55");
        assert_eq!(ovpn.port, 443);
        assert!(ovpn.use_tcp);
    }

    #[tokio::test]
    async fn tunnel_manager_dry_run_connect_disconnect_transitions() {
        std::env::set_var("BLUEGUARD_DRY_RUN", "1");
        let db = Arc::new(Database::open(Path::new(":memory:")).unwrap());
        let mgr = TunnelManager::new(db);

        let initial = mgr.snapshot();
        assert_eq!(initial.status, TunnelStatus::Disconnected);
        assert!(!initial.kill_switch_active);

        let node = ServerNode {
            id: "wg-dry-1".to_string(),
            name: "Dry Run WG".to_string(),
            country_code: "NL".to_string(),
            country_name: "Netherlands".to_string(),
            city: "Amsterdam".to_string(),
            host: "198.51.100.10".to_string(),
            port: 51820,
            protocol: ProtocolKind::WireGuard,
            ping_ms: Some(25),
            speed_mbps: Some(500.0),
            load_pct: Some(15),
            is_favorite: false,
            source: "test".to_string(),
            raw_config: sample_wg_conf(),
            public_key: None,
            last_checked_unix: 1_700_000_000,
            media_ready: false,
        };

        let settings = AppSettings::default();
        let connected = mgr.connect(node, settings, None).await.unwrap();
        assert_eq!(connected.status, TunnelStatus::Connected);
        assert!(connected.kill_switch_active);
        assert!(connected.active_server.is_some());

        let disconnected = mgr.disconnect().await.unwrap();
        assert_eq!(disconnected.status, TunnelStatus::Disconnected);
        assert!(!disconnected.kill_switch_active);
        assert!(disconnected.active_server.is_none());
        assert!(!mgr.is_active());
    }

    fn make_ipv4_tcp_packet(src_port: u16, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let tcp_hdr_len = 20;
        let total_len = 20 + tcp_hdr_len + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[9] = 6; // TCP
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[32] = ((tcp_hdr_len / 4) as u8) << 4;
        pkt[33] = flags;
        pkt[20 + tcp_hdr_len..].copy_from_slice(payload);
        pkt
    }

    fn make_ipv4_udp_packet(src_port: u16, dst_port: u16, payload_len: usize) -> Vec<u8> {
        let udp_len = 8 + payload_len;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt
    }

    #[test]
    fn qos_queue_prioritizes_dns_syn_ack_over_bulk() {
        const { assert!(SLAB_CAPACITY == 128) };
        const { assert!(SLAB_SLOT_SIZE == 4096) };

        let bulk_pkt = make_ipv4_tcp_packet(50000, 443, 0x18, &[0xAB; 1200]);
        let dns_pkt = make_ipv4_udp_packet(50001, 53, 180);
        let syn_pkt = make_ipv4_tcp_packet(50002, 443, 0x02, &[0x00; 160]);
        let pure_ack_pkt = make_ipv4_tcp_packet(50003, 443, 0x10, &[]);
        let mut tls_payload = vec![0u8; 160];
        tls_payload[0] = 0x16;
        tls_payload[1] = 0x03;
        tls_payload[2] = 0x01;
        let tls_hello_pkt = make_ipv4_tcp_packet(50004, 443, 0x18, &tls_payload);

        assert_eq!(classify_ip_packet_priority(&bulk_pkt), QosPriority::Normal);
        assert_eq!(classify_ip_packet_priority(&dns_pkt), QosPriority::High);
        assert_eq!(classify_ip_packet_priority(&syn_pkt), QosPriority::High);
        assert_eq!(
            classify_ip_packet_priority(&pure_ack_pkt),
            QosPriority::High
        );
        assert_eq!(
            classify_ip_packet_priority(&tls_hello_pkt),
            QosPriority::High
        );

        let mut slab = PacketSlab::new(SLAB_CAPACITY);
        let mut queue: QosTxQueue<(&str, SlabPacket)> = QosTxQueue::new(8, 2);

        // Fill bulk normal queue past capacity to verify anti-bufferbloat head-drop.
        for label in ["bulk-1", "bulk-2", "bulk-3"] {
            let sp = slab.write_slot(&bulk_pkt).unwrap();
            if let Some((_, evicted)) = queue.push(QosPriority::Normal, (label, sp)) {
                slab.release(evicted.slot);
            }
        }
        assert_eq!(queue.dropped_normal(), 1);
        assert_eq!(queue.normal_len(), 2);

        // Push high-priority packets after bulk traffic.
        for (label, pkt) in [
            ("dns", &dns_pkt),
            ("syn", &syn_pkt),
            ("ack", &pure_ack_pkt),
            ("tls", &tls_hello_pkt),
        ] {
            let sp = slab.write_slot(pkt).unwrap();
            let prio = classify_ip_packet_priority(pkt);
            assert_eq!(prio, QosPriority::High);
            assert!(queue.push(prio, (label, sp)).is_none());
        }

        let mut drained = Vec::new();
        while let Some((_prio, (label, sp))) = queue.pop() {
            drained.push(label);
            slab.release(sp.slot);
        }

        assert_eq!(
            drained,
            vec!["dns", "syn", "ack", "tls", "bulk-2", "bulk-3"]
        );
        assert_eq!(slab.available(), SLAB_CAPACITY);
    }

    #[tokio::test]
    async fn disconnect_completes_without_blocking_and_keeps_3s_reconnect_delay() {
        assert_eq!(RECONNECT_DELAY, Duration::from_secs(3));
        assert_eq!(RECONNECT_DELAY_MS, 3_000);
        assert_eq!(DISCONNECT_JOIN_TIMEOUT, Duration::from_millis(150));

        let db = Arc::new(Database::open(Path::new(":memory:")).unwrap());
        let mgr = TunnelManager::new(db);
        mgr.active_flag.store(true, Ordering::Release);
        assert!(mgr.is_active());

        // Simulate a stalled worker that ignores shutdown and never completes on its own.
        let stalled = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        *mgr.lock_worker() = Some(stalled);

        let started = Instant::now();
        let snap = mgr.disconnect().await.unwrap();
        let elapsed = started.elapsed();

        assert_eq!(snap.status, TunnelStatus::Disconnected);
        assert!(!mgr.is_active());
        assert!(
            elapsed < Duration::from_secs(1),
            "disconnect should abort stalled worker after 150ms, took {elapsed:?}"
        );
    }

    #[test]
    fn degradation_monitor_triggers_after_5s_and_picks_next_media_node() {
        const { assert!(DEGRADATION_WINDOW.as_secs() == 5) };
        assert!((LOSS_THRESHOLD_PCT - 10.0).abs() < f64::EPSILON);

        let mut monitor = DegradationMonitor::new();
        let t0 = Instant::now();

        assert!(!monitor.record_loss_pct_at(15.0, t0));
        assert!(monitor.is_degraded());
        assert!(!monitor.record_loss_pct_at(15.0, t0 + Duration::from_secs(4)));

        // Recovery below threshold resets the degradation window.
        assert!(!monitor.record_loss_pct_at(2.0, t0 + Duration::from_millis(4500)));
        assert!(!monitor.is_degraded());

        // Continuous >= 10% loss for 5s triggers failover.
        let t1 = t0 + Duration::from_secs(5);
        assert!(!monitor.record_loss_pct_at(12.0, t1));
        assert!(!monitor.record_loss_pct_at(12.0, t1 + Duration::from_secs(4)));
        assert!(monitor.record_loss_pct_at(12.0, t1 + Duration::from_secs(5)));

        let make_candidate = |id: &str, media_ready: bool, ping_ms: Option<u32>| ServerNode {
            id: id.to_string(),
            name: id.to_string(),
            country_code: "NL".to_string(),
            country_name: "Netherlands".to_string(),
            city: "Amsterdam".to_string(),
            host: "198.51.100.10".to_string(),
            port: 51820,
            protocol: ProtocolKind::WireGuard,
            ping_ms,
            speed_mbps: None,
            load_pct: None,
            is_favorite: false,
            source: "test".to_string(),
            raw_config: String::new(),
            public_key: None,
            last_checked_unix: 0,
            media_ready,
        };

        let candidates = vec![
            make_candidate("current-warp", true, Some(10)),
            make_candidate("fast-non-media", false, Some(15)),
            make_candidate("media-slow", true, Some(90)),
            make_candidate("media-fast", true, Some(35)),
        ];

        let next = select_next_failover_node(&candidates, Some("current-warp")).unwrap();
        assert_eq!(next.id, "media-fast");
        assert!(next.media_ready);
    }
}
