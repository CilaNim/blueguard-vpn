use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::models::{ProtocolKind, RefreshProgress, ServerNode};
use crate::warp::WARP_SOURCE;

pub const DEFAULT_CHECK_CONCURRENCY: usize = 24;
pub const TCP_CONNECT_TIMEOUT_MS: u64 = 1800;
pub const UDP_PROBE_TIMEOUT_MS: u64 = 1500;
pub const MAX_ACCEPTABLE_PING_MS: u32 = 1500;
pub const MEDIA_READY_MAX_RTT_MS: u32 = 150;
pub const MEDIA_READY_MIN_KBPS: f32 = 256.0;

const MAX_THROUGHPUT_PROBE_BYTES: usize = 256 * 1024;
const META_SNI_HOST: &str = "i.instagram.com";

/// Minimal 4-byte WireGuard message header type check probe (kept non-malformed length).
/// Silent-drop peers return no reply; we treat UDP send success without ICMP PortUnreachable as reachable.
const WG_PROBE_LEN: usize = 32;

pub struct NodeChecker {
    concurrency: usize,
    tcp_timeout: Duration,
    udp_timeout: Duration,
    max_ping_ms: u32,
}

impl Default for NodeChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeChecker {
    pub fn new() -> Self {
        Self {
            concurrency: DEFAULT_CHECK_CONCURRENCY,
            tcp_timeout: Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
            udp_timeout: Duration::from_millis(UDP_PROBE_TIMEOUT_MS),
            max_ping_ms: MAX_ACCEPTABLE_PING_MS,
        }
    }

    pub fn with_timeouts(mut self, tcp_timeout: Duration, udp_timeout: Duration) -> Self {
        self.tcp_timeout = tcp_timeout;
        self.udp_timeout = udp_timeout;
        self
    }

    pub fn with_max_ping_ms(mut self, max_ping_ms: u32) -> Self {
        self.max_ping_ms = max_ping_ms;
        self
    }

    /// Probes nodes concurrently, removes unreachable or slow relays (`ping_ms > 1500`),
    /// evaluates `media_ready`, and sorts favorites, media-ready nodes, and fast tiers first.
    pub async fn check_all(
        &self,
        nodes: Vec<ServerNode>,
        progress_tx: Option<mpsc::Sender<RefreshProgress>>,
    ) -> Vec<ServerNode> {
        let inactive = AtomicBool::new(false);
        self.check_all_guarded(nodes, &inactive, progress_tx).await
    }

    /// Guarded variant of [`Self::check_all`] that skips all network probes whenever
    /// `tunnel_active` is `true` and aborts mid-batch if the tunnel activates during checks.
    pub async fn check_all_guarded(
        &self,
        nodes: Vec<ServerNode>,
        tunnel_active: &AtomicBool,
        progress_tx: Option<mpsc::Sender<RefreshProgress>>,
    ) -> Vec<ServerNode> {
        if tunnel_active.load(AtomicOrdering::Acquire) {
            let total = nodes.len();
            send_progress(&progress_tx, "skipped", total, 0, total, total).await;
            return nodes;
        }

        let total = nodes.len();
        if total == 0 {
            send_progress(&progress_tx, "done", 0, 0, 0, 0).await;
            return Vec::new();
        }

        let original_nodes = nodes.clone();
        send_progress(&progress_tx, "checking", total, 0, 0, total).await;

        let semaphore = Arc::new(Semaphore::new(self.concurrency));
        let checked = Arc::new(AtomicUsize::new(0));
        let alive = Arc::new(AtomicUsize::new(0));
        let mut join_set = JoinSet::new();

        for mut node in nodes {
            if tunnel_active.load(AtomicOrdering::Acquire) {
                join_set.abort_all();
                send_progress(&progress_tx, "skipped", total, 0, total, total).await;
                return original_nodes;
            }

            let sem = Arc::clone(&semaphore);
            let checked_c = Arc::clone(&checked);
            let alive_c = Arc::clone(&alive);
            let tcp_to = self.tcp_timeout;
            let udp_to = self.udp_timeout;
            let max_ping = self.max_ping_ms;
            let tx = progress_tx.clone();

            join_set.spawn(async move {
                let _permit = match sem.acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => return None,
                };

                let rtt = match node.protocol {
                    ProtocolKind::WireGuard => {
                        probe_wireguard_udp(&node.host, node.port, udp_to).await
                    }
                    ProtocolKind::OpenVpn if node.city.eq_ignore_ascii_case("UDP") => {
                        probe_udp_reachable(&node.host, node.port, udp_to).await
                    }
                    _ => probe_tcp_rtt(&node.host, node.port, tcp_to).await,
                };

                let now_checked = checked_c.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                let kept = match rtt {
                    Some(ms) if ms <= max_ping => {
                        let sni_ok = if !node.source.eq_ignore_ascii_case(WARP_SOURCE)
                            && ms <= MEDIA_READY_MAX_RTT_MS
                            && !matches!(node.protocol, ProtocolKind::WireGuard)
                            && !(node.protocol == ProtocolKind::OpenVpn
                                && node.city.eq_ignore_ascii_case("UDP"))
                        {
                            let sni_limit = tcp_to.min(Duration::from_millis(800));
                            probe_meta_tls_sni(&node.host, node.port, META_SNI_HOST, sni_limit)
                                .await
                        } else {
                            false
                        };

                        node.ping_ms = Some(ms);
                        node.media_ready = evaluate_media_ready(&node, ms, sni_ok, None);
                        node.last_checked_unix = Utc::now().timestamp();
                        alive_c.fetch_add(1, AtomicOrdering::Relaxed);
                        Some(node)
                    }
                    _ => None,
                };

                let now_alive = alive_c.load(AtomicOrdering::Relaxed);
                send_progress(&tx, "checking", total, now_checked, now_alive, total).await;
                kept
            });
        }

        let mut results = Vec::new();
        let mut guard_tick = tokio::time::interval(Duration::from_millis(50));
        guard_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if tunnel_active.load(AtomicOrdering::Acquire) {
                join_set.abort_all();
                send_progress(&progress_tx, "skipped", total, 0, total, total).await;
                return original_nodes;
            }

            tokio::select! {
                _ = guard_tick.tick() => {
                    if tunnel_active.load(AtomicOrdering::Acquire) {
                        join_set.abort_all();
                        send_progress(&progress_tx, "skipped", total, 0, total, total).await;
                        return original_nodes;
                    }
                }
                next = join_set.join_next() => {
                    match next {
                        Some(Ok(Some(node))) => results.push(node),
                        Some(_) => {}
                        None => break,
                    }
                }
            }
        }

        sort_nodes(&mut results);
        send_progress(&progress_tx, "done", total, total, results.len(), total).await;
        results
    }
}

pub async fn probe_tcp_rtt(host: &str, port: u16, limit: Duration) -> Option<u32> {
    let target = format_target(host, port);
    let started = Instant::now();
    match timeout(limit, TcpStream::connect(&target)).await {
        Ok(Ok(stream)) => {
            let elapsed_ms = started.elapsed().as_millis().max(1) as u32;
            drop(stream);
            Some(elapsed_ms)
        }
        _ => None,
    }
}

/// Sends a minimal TLS 1.2/1.3 ClientHello with the given SNI and checks for a valid
/// TLS Handshake record reply (`0x16 0x03 ...`), requiring zero OpenSSL dependency.
pub async fn probe_meta_tls_sni(host: &str, port: u16, sni: &str, limit: Duration) -> bool {
    let target = format_target(host, port);
    let Some(hello) = build_minimal_tls_client_hello(sni) else {
        return false;
    };

    let res = timeout(limit, async {
        let mut stream = TcpStream::connect(&target).await.ok()?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&hello).await.ok()?;
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.ok()?;
        Some(hdr[0] == 0x16 && hdr[1] == 0x03)
    })
    .await;

    matches!(res, Ok(Some(true)))
}

/// Measures approximate throughput in kbps by streaming up to `max_bytes` (capped at 256 KB)
/// and dropping each chunk immediately so RAM overhead stays near zero.
pub async fn probe_throughput_kbps(url: &str, max_bytes: usize, limit: Duration) -> Option<f32> {
    let cap = max_bytes.clamp(1, MAX_THROUGHPUT_PROBE_BYTES);
    let effective_limit = limit.min(Duration::from_millis(1500));

    let client = reqwest::Client::builder()
        .timeout(effective_limit)
        .build()
        .ok()?;

    let started = Instant::now();
    let resp = timeout(effective_limit, client.get(url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }

    let mut stream = resp.bytes_stream();
    let mut total_bytes = 0usize;
    while total_bytes < cap {
        let remaining = effective_limit.checked_sub(started.elapsed())?;
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                total_bytes = total_bytes.saturating_add(chunk.len());
                drop(chunk);
            }
            _ => break,
        }
    }

    if total_bytes == 0 {
        return None;
    }
    let elapsed_secs = started.elapsed().as_secs_f64().max(0.001);
    Some(((total_bytes as f64 * 8.0) / 1000.0 / elapsed_secs) as f32)
}

/// Determines whether a node qualifies as `media_ready` for fast Instagram Reels/Stories.
pub fn evaluate_media_ready(
    node: &ServerNode,
    rtt_ms: u32,
    sni_ok: bool,
    speed_kbps: Option<f32>,
) -> bool {
    if node.source.eq_ignore_ascii_case(WARP_SOURCE) {
        return true;
    }
    if rtt_ms > MEDIA_READY_MAX_RTT_MS {
        return false;
    }
    sni_ok
        || speed_kbps.is_some_and(|kbps| kbps >= MEDIA_READY_MIN_KBPS)
        || is_vless_reality(node)
        || is_ss_2022(node)
}

/// Probes a WireGuard UDP endpoint.
/// WireGuard silently drops unauthenticated probes, so we only treat explicit socket/ICMP errors
/// as unreachable and fall back to a bounded soft reachability estimate when silent.
pub async fn probe_wireguard_udp(host: &str, port: u16, limit: Duration) -> Option<u32> {
    let target = format_target(host, port);
    let bind_addr = if host.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };

    let socket = UdpSocket::bind(bind_addr).await.ok()?;
    timeout(limit, socket.connect(&target)).await.ok()?.ok()?;

    let probe = [0u8; WG_PROBE_LEN];
    let started = Instant::now();
    socket.send(&probe).await.ok()?;

    let mut recv_buf = [0u8; 64];
    let wait_window = limit.min(Duration::from_millis(600));
    match timeout(wait_window, socket.recv(&mut recv_buf)).await {
        Ok(Ok(_)) => Some(started.elapsed().as_millis().max(1) as u32),
        Ok(Err(_)) => None,
        Err(_) => {
            // Silent timeout is expected for valid WireGuard peers that ignore non-handshake packets.
            Some(started.elapsed().as_millis().max(1) as u32)
        }
    }
}

async fn probe_udp_reachable(host: &str, port: u16, limit: Duration) -> Option<u32> {
    let target = format_target(host, port);
    let bind_addr = if host.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };

    let socket = UdpSocket::bind(bind_addr).await.ok()?;
    timeout(limit, socket.connect(&target)).await.ok()?.ok()?;

    // OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 minimal header probe (14 bytes).
    let probe: [u8; 14] = [0x38, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let started = Instant::now();
    socket.send(&probe).await.ok()?;

    let mut recv_buf = [0u8; 64];
    match timeout(limit, socket.recv(&mut recv_buf)).await {
        Ok(Ok(_)) => Some(started.elapsed().as_millis().max(1) as u32),
        Ok(Err(_)) => None,
        Err(_) => None,
    }
}

pub fn sort_nodes(nodes: &mut [ServerNode]) {
    nodes.sort_by(|a, b| {
        b.is_favorite
            .cmp(&a.is_favorite)
            .then_with(|| b.media_ready.cmp(&a.media_ready))
            .then_with(|| protocol_tier(a).cmp(&protocol_tier(b)))
            .then_with(|| {
                let pa = a.ping_ms.unwrap_or(u32::MAX);
                let pb = b.ping_ms.unwrap_or(u32::MAX);
                pa.cmp(&pb)
            })
            .then_with(|| a.country_code.cmp(&b.country_code))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn protocol_tier(node: &ServerNode) -> u8 {
    if node.source.eq_ignore_ascii_case(WARP_SOURCE) {
        0
    } else if is_vless_reality(node) {
        1
    } else if is_ss_2022(node) {
        2
    } else {
        match node.protocol {
            ProtocolKind::Shadowsocks => 3,
            ProtocolKind::Vless => 4,
            ProtocolKind::WireGuard => 5,
            ProtocolKind::OpenVpn => 6,
        }
    }
}

fn is_vless_reality(node: &ServerNode) -> bool {
    node.protocol == ProtocolKind::Vless
        && node
            .raw_config
            .to_ascii_lowercase()
            .contains("security=reality")
}

fn is_ss_2022(node: &ServerNode) -> bool {
    node.protocol == ProtocolKind::Shadowsocks
        && (node.city.to_ascii_lowercase().starts_with("2022-blake3-")
            || node
                .raw_config
                .to_ascii_lowercase()
                .contains("2022-blake3-"))
}

fn build_minimal_tls_client_hello(sni: &str) -> Option<Vec<u8>> {
    let sni_bytes = sni.trim().as_bytes();
    if sni_bytes.is_empty() || sni_bytes.len() > 253 {
        return None;
    }

    let mut exts = Vec::with_capacity(64 + sni_bytes.len());
    // server_name (0x0000)
    let name_len = sni_bytes.len() as u16;
    let list_len = name_len + 3;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(list_len + 2).to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&name_len.to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // supported_groups (0x000a): x25519, secp256r1
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // ec_point_formats (0x000b): uncompressed
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x02, 0x01,
    ]);
    // supported_versions (0x002b): TLS 1.3, TLS 1.2
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    let random: [u8; 32] = rand::random();
    body.extend_from_slice(&random);
    body.push(0x00); // session_id len = 0
                     // Cipher suites (TLS 1.3 + common TLS 1.2 AEAD)
    let suites: &[u8] = &[
        0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8,
    ];
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(suites);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = hs_len + 4;
    let mut out = Vec::with_capacity(5 + rec_len);
    out.push(0x16); // Handshake
    out.extend_from_slice(&[0x03, 0x01]); // legacy record version TLS 1.0
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01); // ClientHello
    out.push(((hs_len >> 16) & 0xFF) as u8);
    out.push(((hs_len >> 8) & 0xFF) as u8);
    out.push((hs_len & 0xFF) as u8);
    out.extend_from_slice(&body);
    Some(out)
}

fn format_target(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn send_progress(
    tx: &Option<mpsc::Sender<RefreshProgress>>,
    stage: &str,
    fetched: usize,
    checked: usize,
    alive: usize,
    total: usize,
) {
    let Some(sender) = tx else {
        return;
    };
    let percent = checked
        .saturating_mul(100)
        .checked_div(total)
        .map_or(100, |p| p.min(100) as u8);
    let _ = sender.try_send(RefreshProgress {
        stage: stage.to_string(),
        fetched,
        checked,
        alive,
        total,
        percent,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn make_node(id: &str, country: &str, host: &str, port: u16, fav: bool) -> ServerNode {
        ServerNode {
            id: id.to_string(),
            name: format!("{country}-{id}"),
            country_code: country.to_string(),
            country_name: country.to_string(),
            city: "TCP".to_string(),
            host: host.to_string(),
            port,
            protocol: ProtocolKind::Vless,
            ping_ms: None,
            speed_mbps: None,
            load_pct: None,
            is_favorite: fav,
            source: "test".to_string(),
            raw_config: String::new(),
            public_key: None,
            last_checked_unix: 0,
            media_ready: false,
        }
    }

    #[tokio::test]
    async fn measures_live_tcp_listener_and_filters_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();

        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let checker = NodeChecker::new()
            .with_timeouts(Duration::from_millis(800), Duration::from_millis(500));

        let (tx, mut rx) = mpsc::channel(16);
        let nodes = vec![
            make_node("open", "DE", "127.0.0.1", open_port, false),
            make_node("dead", "FR", "127.0.0.1", closed_port, false),
        ];

        let alive = checker.check_all(nodes, Some(tx)).await;
        let _ = accept_task.await;

        assert_eq!(alive.len(), 1);
        assert_eq!(alive[0].id, "open");
        assert!(alive[0].ping_ms.is_some());
        assert!(alive[0].ping_ms.unwrap() <= 800);

        let mut saw_done = false;
        while let Ok(progress) = rx.try_recv() {
            if progress.stage == "done" {
                saw_done = true;
                assert_eq!(progress.percent, 100);
                assert_eq!(progress.alive, 1);
            }
        }
        assert!(saw_done);
    }

    #[test]
    fn sorts_favorites_then_media_ready_then_tier_then_ping() {
        let mut fav = make_node("fav", "JP", "127.0.0.1", 443, true);
        fav.protocol = ProtocolKind::OpenVpn;
        fav.ping_ms = Some(200);

        let mut warp = make_node("warp", "US", "127.0.0.1", 2408, false);
        warp.protocol = ProtocolKind::WireGuard;
        warp.source = WARP_SOURCE.to_string();
        warp.media_ready = true;
        warp.ping_ms = Some(90);

        let mut reality = make_node("reality", "DE", "127.0.0.1", 443, false);
        reality.raw_config = "vless://id@host:443?security=reality".to_string();
        reality.media_ready = true;
        reality.ping_ms = Some(80);

        let mut ss2022 = make_node("ss2022", "FR", "127.0.0.1", 443, false);
        ss2022.protocol = ProtocolKind::Shadowsocks;
        ss2022.city = "2022-BLAKE3-AES-128-GCM".to_string();
        ss2022.media_ready = true;
        ss2022.ping_ms = Some(50);

        let mut plain_ss = make_node("ss", "DE", "127.0.0.1", 8388, false);
        plain_ss.protocol = ProtocolKind::Shadowsocks;
        plain_ss.ping_ms = Some(20);

        let mut ovpn = make_node("ovpn", "US", "127.0.0.1", 1194, false);
        ovpn.protocol = ProtocolKind::OpenVpn;
        ovpn.ping_ms = Some(15);

        let mut list = vec![ovpn, plain_ss, ss2022, reality, warp, fav];
        sort_nodes(&mut list);

        let ids: Vec<&str> = list.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["fav", "warp", "reality", "ss2022", "ss", "ovpn"]);
    }

    #[test]
    fn evaluates_media_ready_policy() {
        let mut warp = make_node("w", "US", "127.0.0.1", 2408, false);
        warp.source = WARP_SOURCE.to_string();
        assert!(evaluate_media_ready(&warp, 500, false, None));

        let mut reality = make_node("r", "DE", "127.0.0.1", 443, false);
        reality.raw_config = "vless://id@host:443?security=reality".to_string();
        assert!(evaluate_media_ready(&reality, 120, false, None));
        assert!(!evaluate_media_ready(&reality, 180, true, Some(1024.0)));

        let plain = make_node("p", "DE", "127.0.0.1", 443, false);
        assert!(evaluate_media_ready(&plain, 100, true, None));
        assert!(evaluate_media_ready(&plain, 100, false, Some(300.0)));
        assert!(!evaluate_media_ready(&plain, 100, false, Some(100.0)));
    }

    #[tokio::test]
    async fn checker_skips_all_probes_while_tunnel_active() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_c = Arc::clone(&accepted);

        let accept_task = tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                accepted_c.fetch_add(1, AtomicOrdering::SeqCst);
            }
        });

        let checker = NodeChecker::new()
            .with_timeouts(Duration::from_millis(500), Duration::from_millis(500));
        let tunnel_active = AtomicBool::new(true);
        let nodes = vec![
            make_node("n1", "DE", "127.0.0.1", port, false),
            make_node("n2", "NL", "127.0.0.1", port, true),
        ];

        let (tx, mut rx) = mpsc::channel(8);
        let returned = checker
            .check_all_guarded(nodes, &tunnel_active, Some(tx))
            .await;

        tokio::time::sleep(Duration::from_millis(25)).await;
        accept_task.abort();

        assert_eq!(accepted.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(returned.len(), 2);
        assert_eq!(returned[0].id, "n1");
        assert_eq!(returned[1].id, "n2");
        assert!(returned[0].ping_ms.is_none());
        assert!(returned[1].ping_ms.is_none());

        let progress = rx.try_recv().unwrap();
        assert_eq!(progress.stage, "skipped");
    }
}
