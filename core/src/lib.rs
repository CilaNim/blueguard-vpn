pub mod checker;
pub mod db;
pub mod dns_filter;
pub mod fetcher;
#[cfg(target_os = "ios")]
pub mod ffi_ios;
pub mod ios_engine;
#[cfg(target_os = "android")]
pub mod jni_bridge;
pub mod metrics;
pub mod models;
pub mod tunnel;
pub mod updater;
pub mod warp;

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use chrono::Utc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub use crate::checker::NodeChecker;
pub use crate::db::Database;
pub use crate::dns_filter::{
    build_ipv4_udp_dns_reply, extract_ipv4_udp_dns_query, extract_ipv4_udp_dns_response,
    DnsLruCache, DNS_CACHE_MAX_ENTRIES, DNS_CACHE_MAX_TTL_SECS, DNS_CACHE_MIN_TTL_SECS,
    INSTAGRAM_ANDROID_PKG, INSTAGRAM_DOMAINS, MTU_FIXED, TCP_MSS_CLAMP,
};
pub use crate::fetcher::{default_bootstrap_nodes, import_user_config, NodeFetcher};
pub use crate::ios_engine::{
    parse_excluded_ipv4_routes, IosPacketEngine, IOS_DNS_CACHE_CAPACITY, IOS_EXT_MEMORY_LIMIT_MB,
    IOS_EXT_SOFT_WARN_MB,
};
pub use crate::metrics::{current_rss_mb, TrafficCounters};
pub use crate::models::{
    AppSettings, CoreError, DnsProtocol, LogEntry, ProtocolKind, RefreshProgress, ServerNode,
    TunnelSnapshot, TunnelStatus,
};
pub use crate::tunnel::{
    classify_ip_packet_priority, configure_tcp_stream, configure_udp_socket,
    select_next_failover_node, DegradationMonitor, PacketSlab, QosPriority, QosTxQueue, SlabPacket,
    TunnelManager,
};
pub use crate::tunnel::{
    DEGRADATION_WINDOW, DISCONNECT_JOIN_TIMEOUT, LOSS_THRESHOLD_PCT, RECONNECT_DELAY,
    RECONNECT_DELAY_MS, SLAB_CAPACITY, SLAB_SLOT_SIZE, UDP_BATCH_SIZE,
};
pub use crate::updater::{PlatformAsset, UpdateError, UpdateState, VersionManifest};
pub use crate::warp::{WarpProfile, CLOUDFLARE_WARP_REG_URL};

pub struct BlueGuardEngine {
    db: Arc<Database>,
    tunnel: Arc<TunnelManager>,
    fetcher: Arc<NodeFetcher>,
    checker: Arc<NodeChecker>,
}

const DEAD_LEGACY_BOOTSTRAP_HOSTS: &[&str] =
    &["104.16.63.239", "47.254.144.142", "198.100.154.175"];

impl BlueGuardEngine {
    pub fn new(db_path: &Path) -> Result<Self, CoreError> {
        let db = Arc::new(Database::open(db_path)?);
        let tunnel = Arc::new(TunnelManager::new(Arc::clone(&db)));
        let fetcher = Arc::new(NodeFetcher::new());
        let checker = Arc::new(NodeChecker::new());

        let pruned = db.prune_dead_bootstrap_servers(DEAD_LEGACY_BOOTSTRAP_HOSTS)?;
        if pruned > 0 {
            let _ = db.append_log(
                "INFO",
                "blueguard::engine",
                &format!("pruned {pruned} dead legacy bootstrap node(s)"),
            );
        }

        if db.list_servers(None, None)?.is_empty() {
            let seeds = default_bootstrap_nodes();
            if !seeds.is_empty() {
                db.upsert_servers(&seeds)?;
                let _ = db.append_log(
                    "INFO",
                    "blueguard::engine",
                    &format!("seeded {} EU/US bootstrap nodes", seeds.len()),
                );
            }
        }

        let _ = db.append_log("INFO", "blueguard::engine", "engine initialized");

        Ok(Self {
            db,
            tunnel,
            fetcher,
            checker,
        })
    }

    pub fn is_tunnel_active(&self) -> bool {
        self.tunnel.is_active()
    }

    pub async fn refresh_servers(
        &self,
        progress_tx: Option<mpsc::Sender<RefreshProgress>>,
    ) -> Result<Vec<ServerNode>, CoreError> {
        if self.is_tunnel_active() {
            let cached = self.db.list_servers(None, None)?;
            let count = cached.len();
            if let Some(tx) = &progress_tx {
                let _ = tx.try_send(RefreshProgress {
                    stage: "done".to_string(),
                    fetched: count,
                    checked: count,
                    alive: count,
                    total: count,
                    percent: 100,
                });
            }
            return Ok(cached);
        }

        if let Some(tx) = &progress_tx {
            let _ = tx.try_send(RefreshProgress {
                stage: "fetching".to_string(),
                fetched: 0,
                checked: 0,
                alive: 0,
                total: 0,
                percent: 5,
            });
        }

        let fetched = self.fetcher.fetch_all_with_db(&self.db).await?;
        let fetched_count = fetched.len();
        let _ = self.db.append_log(
            "INFO",
            "blueguard::engine",
            &format!("fetched {fetched_count} candidate nodes"),
        );

        let active_flag = self.tunnel.active_flag();
        let alive = self
            .checker
            .check_all_guarded(fetched, &active_flag, progress_tx)
            .await;

        if !active_flag.load(Ordering::Acquire) {
            self.db.upsert_servers(&alive)?;
            let _ = self.db.append_log(
                "INFO",
                "blueguard::engine",
                &format!("stored {} reachable nodes", alive.len()),
            );
        }

        self.db.list_servers(None, None)
    }

    pub fn refresh_servers_background(
        &self,
        progress_tx: Option<mpsc::Sender<RefreshProgress>>,
    ) -> JoinHandle<Result<Vec<ServerNode>, CoreError>> {
        let db = Arc::clone(&self.db);
        let tunnel = Arc::clone(&self.tunnel);
        let fetcher = Arc::clone(&self.fetcher);
        let checker = Arc::clone(&self.checker);

        tokio::spawn(async move {
            if tunnel.is_active() {
                let cached = db.list_servers(None, None)?;
                let count = cached.len();
                if let Some(tx) = &progress_tx {
                    let _ = tx.try_send(RefreshProgress {
                        stage: "done".to_string(),
                        fetched: count,
                        checked: count,
                        alive: count,
                        total: count,
                        percent: 100,
                    });
                }
                return Ok(cached);
            }

            let fetched = fetcher.fetch_all_with_db(&db).await?;
            let active_flag = tunnel.active_flag();
            let alive = checker
                .check_all_guarded(fetched, &active_flag, progress_tx)
                .await;
            if !active_flag.load(Ordering::Acquire) {
                db.upsert_servers(&alive)?;
            }
            db.list_servers(None, None)
        })
    }

    pub fn select_failover_server(&self) -> Result<Option<ServerNode>, CoreError> {
        let current_id = self.tunnel.active_server_id();
        let candidates = self.db.list_servers(None, None)?;
        Ok(select_next_failover_node(
            &candidates,
            current_id.as_deref(),
        ))
    }

    pub fn import_config(&self, raw: &str) -> Result<Vec<ServerNode>, CoreError> {
        let nodes = import_user_config(raw)?;
        self.db.upsert_servers(&nodes)?;
        let _ = self.db.append_log(
            "INFO",
            "blueguard::engine",
            &format!("imported {} node(s)", nodes.len()),
        );
        Ok(nodes)
    }

    pub fn list_servers(
        &self,
        query: Option<&str>,
        protocol: Option<ProtocolKind>,
    ) -> Result<Vec<ServerNode>, CoreError> {
        self.db.list_servers(query, protocol)
    }

    pub fn toggle_favorite(&self, server_id: &str) -> Result<bool, CoreError> {
        self.db.toggle_favorite(server_id)
    }

    pub async fn connect(
        &self,
        server_id: &str,
        android_tun_fd: Option<i32>,
    ) -> Result<TunnelSnapshot, CoreError> {
        let node = self
            .db
            .get_server(server_id)?
            .ok_or_else(|| CoreError::Tunnel(format!("server not found: {server_id}")))?;
        let settings = self.db.get_settings()?;

        let _ = self.db.append_log(
            "INFO",
            "blueguard::engine",
            &format!("connecting to {} ({})", node.name, node.protocol.as_str()),
        );

        self.tunnel.connect(node, settings, android_tun_fd).await
    }

    pub async fn disconnect(&self) -> Result<TunnelSnapshot, CoreError> {
        let _ = self
            .db
            .append_log("INFO", "blueguard::engine", "disconnect requested");
        self.tunnel.disconnect().await
    }

    pub fn snapshot(&self) -> TunnelSnapshot {
        self.tunnel.snapshot()
    }

    pub fn get_settings(&self) -> Result<AppSettings, CoreError> {
        self.db.get_settings()
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), CoreError> {
        self.db.save_settings(settings)?;
        let _ = self
            .db
            .append_log("INFO", "blueguard::engine", "settings updated");
        Ok(())
    }

    pub fn export_logs(&self) -> Result<String, CoreError> {
        self.db.export_logs()
    }

    pub fn clear_logs(&self) -> Result<(), CoreError> {
        self.db.clear_logs()
    }

    pub async fn check_for_update(
        &self,
        current_version_code: u32,
        current_version_name: &str,
        url_override: Option<&str>,
    ) -> Result<Option<VersionManifest>, UpdateError> {
        let target_url = url_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(updater::resolve_version_json_url);

        let result = updater::check_for_update_from_url(&target_url, current_version_code).await?;

        let state = UpdateState {
            current_version_code,
            current_version_name: current_version_name.to_string(),
            last_check_unix: Utc::now().timestamp(),
            last_remote_version_code: result.as_ref().map(|m| m.version_code),
            last_remote_version_name: result.as_ref().map(|m| m.version_name.clone()),
        };
        self.db
            .save_update_state(&state)
            .map_err(|err| UpdateError::Database(err.to_string()))?;

        let _ = self.db.append_log(
            "INFO",
            "blueguard::updater",
            &match &result {
                Some(manifest) => format!(
                    "update available: {} ({})",
                    manifest.version_name, manifest.version_code
                ),
                None => format!("up to date at {current_version_name} ({current_version_code})"),
            },
        );

        Ok(result)
    }

    pub async fn download_update<F>(
        &self,
        asset: &PlatformAsset,
        dest_dir: &Path,
        filename: &str,
        progress_cb: F,
    ) -> Result<PathBuf, UpdateError>
    where
        F: FnMut(u8) + Send,
    {
        updater::download_and_verify(asset, dest_dir, filename, progress_cb).await
    }

    pub fn get_update_state(&self) -> Result<Option<UpdateState>, CoreError> {
        self.db.get_update_state()
    }

    pub fn record_installed_version(
        &self,
        version_code: u32,
        version_name: &str,
    ) -> Result<(), CoreError> {
        let next = match self.db.get_update_state()? {
            Some(mut state) => {
                state.current_version_code = version_code;
                state.current_version_name = version_name.to_string();
                if matches!(
                    state.last_remote_version_code,
                    Some(remote) if remote <= version_code
                ) {
                    state.last_remote_version_code = None;
                    state.last_remote_version_name = None;
                }
                state
            }
            None => UpdateState {
                current_version_code: version_code,
                current_version_name: version_name.to_string(),
                last_check_unix: 0,
                last_remote_version_code: None,
                last_remote_version_name: None,
            },
        };
        self.db.save_update_state(&next)
    }
}
