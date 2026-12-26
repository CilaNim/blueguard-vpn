use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::models::{ProtocolKind, RefreshProgress, ServerNode};

pub const DEFAULT_CHECK_CONCURRENCY: usize = 32;
pub const TCP_CONNECT_TIMEOUT_MS: u64 = 1800;
pub const UDP_PROBE_TIMEOUT_MS: u64 = 1500;
pub const MAX_ACCEPTABLE_PING_MS: u32 = 1500;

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
    /// sorts favorites first, then country_code, then RTT.
    pub async fn check_all(
        &self,
        nodes: Vec<ServerNode>,
        progress_tx: Option<mpsc::Sender<RefreshProgress>>,
    ) -> Vec<ServerNode> {
        let total = nodes.len();
        if total == 0 {
            send_progress(&progress_tx, "done", 0, 0, 0, 0).await;
            return Vec::new();
        }

        send_progress(&progress_tx, "checking", total, 0, 0, total).await;

        let semaphore = Arc::new(Semaphore::new(self.concurrency));
        let checked = Arc::new(AtomicUsize::new(0));
        let alive = Arc::new(AtomicUsize::new(0));
        let mut join_set = JoinSet::new();

        for mut node in nodes {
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
                        node.ping_ms = Some(ms);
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
        while let Some(joined) = join_set.join_next().await {
            if let Ok(Some(node)) = joined {
                results.push(node);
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
            .then_with(|| a.country_code.cmp(&b.country_code))
            .then_with(|| {
                let pa = a.ping_ms.unwrap_or(u32::MAX);
                let pb = b.ping_ms.unwrap_or(u32::MAX);
                pa.cmp(&pb)
            })
            .then_with(|| a.name.cmp(&b.name))
    });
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
    let percent = if total == 0 {
        100
    } else {
        ((checked.saturating_mul(100)) / total).min(100) as u8
    };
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
    fn sorts_favorites_then_country_then_ping() {
        let mut a = make_node("a", "US", "127.0.0.1", 443, false);
        a.ping_ms = Some(30);
        let mut b = make_node("b", "DE", "127.0.0.1", 443, false);
        b.ping_ms = Some(90);
        let mut c = make_node("c", "DE", "127.0.0.1", 443, false);
        c.ping_ms = Some(20);
        let mut d = make_node("d", "JP", "127.0.0.1", 443, true);
        d.ping_ms = Some(150);

        let mut list = vec![a, b, c, d];
        sort_nodes(&mut list);

        let ids: Vec<&str> = list.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["d", "c", "b", "a"]);
    }
}
