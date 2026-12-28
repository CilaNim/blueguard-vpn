use serde::{Deserialize, Serialize};

pub const DEFAULT_DNS_PRIMARY: &str = "https://dns.adguard-dns.com/dns-query";
pub const DEFAULT_DNS_SECONDARY: &str = "https://dns.adguard-dns.com/dns-query";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolKind {
    #[serde(rename = "WG")]
    WireGuard,
    #[serde(rename = "VLESS")]
    Vless,
    #[serde(rename = "SS")]
    Shadowsocks,
    #[serde(rename = "OVPN")]
    OpenVpn,
}

impl ProtocolKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WireGuard => "WG",
            Self::Vless => "VLESS",
            Self::Shadowsocks => "SS",
            Self::OpenVpn => "OVPN",
        }
    }

    pub fn from_str_lossy(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "WG" | "WIREGUARD" | "WARP" => Some(Self::WireGuard),
            "VLESS" => Some(Self::Vless),
            "SS" | "SHADOWSOCKS" => Some(Self::Shadowsocks),
            "OVPN" | "OPENVPN" => Some(Self::OpenVpn),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsProtocol {
    #[default]
    DoH,
    DoT,
}

impl DnsProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DoH => "DoH",
            Self::DoT => "DoT",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerNode {
    pub id: String,
    pub name: String,
    pub country_code: String,
    pub country_name: String,
    pub city: String,
    pub host: String,
    pub port: u16,
    pub protocol: ProtocolKind,
    pub ping_ms: Option<u32>,
    pub speed_mbps: Option<f32>,
    pub load_pct: Option<u8>,
    pub is_favorite: bool,
    pub source: String,
    pub raw_config: String,
    pub public_key: Option<String>,
    pub last_checked_unix: i64,
    #[serde(default)]
    pub media_ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail")]
pub enum TunnelStatus {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelSnapshot {
    pub status: TunnelStatus,
    pub active_server: Option<ServerNode>,
    pub external_ip: Option<String>,
    pub ram_mb: f32,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub tx_total_bytes: u64,
    pub rx_total_bytes: u64,
    pub uptime_secs: u64,
    pub kill_switch_active: bool,
    pub dns_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub auto_connect: bool,
    pub kill_switch: bool,
    pub block_ipv6: bool,
    pub split_tunneling: bool,
    pub split_excluded_apps: Vec<String>,
    pub split_excluded_domains: Vec<String>,
    pub preferred_protocol: ProtocolKind,
    pub dns_primary: String,
    pub dns_secondary: String,
    pub dns_protocol: DnsProtocol,
    #[serde(default = "default_true")]
    pub instagram_optimization: bool,
    #[serde(default)]
    pub instagram_direct_bypass: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_connect: false,
            kill_switch: true,
            block_ipv6: true,
            split_tunneling: false,
            split_excluded_apps: Vec::new(),
            split_excluded_domains: Vec::new(),
            preferred_protocol: ProtocolKind::WireGuard,
            dns_primary: DEFAULT_DNS_PRIMARY.to_string(),
            dns_secondary: DEFAULT_DNS_SECONDARY.to_string(),
            dns_protocol: DnsProtocol::DoH,
            instagram_optimization: true,
            instagram_direct_bypass: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshProgress {
    pub stage: String,
    pub fetched: usize,
    pub checked: usize,
    pub alive: usize,
    pub total: usize,
    pub percent: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: i64,
    pub timestamp_unix: i64,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("network error: {0}")]
    Network(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("tunnel error: {0}")]
    Tunnel(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("unsupported protocol: {0}")]
    UnsupportedProtocol(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_serde_and_lossy_parse() {
        assert_eq!(
            serde_json::to_string(&ProtocolKind::WireGuard).unwrap(),
            "\"WG\""
        );
        assert_eq!(
            serde_json::to_string(&ProtocolKind::Vless).unwrap(),
            "\"VLESS\""
        );
        assert_eq!(
            serde_json::to_string(&ProtocolKind::Shadowsocks).unwrap(),
            "\"SS\""
        );
        assert_eq!(
            serde_json::to_string(&ProtocolKind::OpenVpn).unwrap(),
            "\"OVPN\""
        );

        assert_eq!(
            ProtocolKind::from_str_lossy("wireguard"),
            Some(ProtocolKind::WireGuard)
        );
        assert_eq!(
            ProtocolKind::from_str_lossy(" SS "),
            Some(ProtocolKind::Shadowsocks)
        );
        assert_eq!(ProtocolKind::from_str_lossy("unknown"), None);
    }

    #[test]
    fn tunnel_status_tagged_serde() {
        let err = TunnelStatus::Error("handshake timeout".to_string());
        let json = serde_json::to_string(&err).unwrap();
        assert_eq!(json, r#"{"state":"Error","detail":"handshake timeout"}"#);

        let connected = serde_json::to_string(&TunnelStatus::Connected).unwrap();
        assert_eq!(connected, r#"{"state":"Connected"}"#);
    }

    #[test]
    fn default_settings_security_posture() {
        let s = AppSettings::default();
        assert!(s.kill_switch);
        assert!(s.block_ipv6);
        assert!(!s.auto_connect);
        assert!(s.instagram_optimization);
        assert!(!s.instagram_direct_bypass);
        assert_eq!(s.preferred_protocol, ProtocolKind::WireGuard);
        assert_eq!(s.dns_protocol, DnsProtocol::DoH);
        assert_eq!(s.dns_primary, DEFAULT_DNS_PRIMARY);
        assert_eq!(s.dns_secondary, DEFAULT_DNS_SECONDARY);

        let legacy_json = r#"{
            "auto_connect": false,
            "kill_switch": true,
            "block_ipv6": true,
            "split_tunneling": false,
            "split_excluded_apps": [],
            "split_excluded_domains": [],
            "preferred_protocol": "WG",
            "dns_primary": "https://dns.adguard-dns.com/dns-query",
            "dns_secondary": "https://dns.adguard-dns.com/dns-query",
            "dns_protocol": "DoH"
        }"#;
        let parsed: AppSettings = serde_json::from_str(legacy_json).unwrap();
        assert!(parsed.instagram_optimization);
        assert!(!parsed.instagram_direct_bypass);
    }
}
