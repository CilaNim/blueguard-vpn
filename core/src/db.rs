use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use base64::{engine::general_purpose, Engine as _};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::models::{AppSettings, CoreError, LogEntry, ProtocolKind, ServerNode};
use crate::updater::UpdateState;
use crate::warp::WarpProfile;

const MAX_LOG_ROWS: i64 = 5000;
const WARP_OBF_SALT: &[u8] = b"blueguard-vpn::warp-profile-v1::local-mask";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS servers (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    country_code      TEXT NOT NULL,
    country_name      TEXT NOT NULL,
    city              TEXT NOT NULL,
    host              TEXT NOT NULL,
    port              INTEGER NOT NULL,
    protocol          TEXT NOT NULL,
    ping_ms           INTEGER,
    speed_mbps        REAL,
    load_pct          INTEGER,
    is_favorite       INTEGER NOT NULL DEFAULT 0,
    source            TEXT NOT NULL,
    raw_config        TEXT NOT NULL,
    public_key        TEXT,
    last_checked_unix INTEGER NOT NULL,
    media_ready       INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_servers_country_ping
    ON servers (country_code, ping_ms);

CREATE INDEX IF NOT EXISTS idx_servers_protocol
    ON servers (protocol);

CREATE TABLE IF NOT EXISTS settings (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    json         TEXT NOT NULL,
    updated_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS local_logs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_unix INTEGER NOT NULL,
    level          TEXT NOT NULL,
    target         TEXT NOT NULL,
    message        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS update_state (
    id                       INTEGER PRIMARY KEY CHECK (id = 1),
    current_version_code     INTEGER NOT NULL,
    current_version_name     TEXT NOT NULL,
    last_check_unix          INTEGER NOT NULL,
    last_remote_version_code INTEGER,
    last_remote_version_name TEXT
);

CREATE TABLE IF NOT EXISTS warp_profile (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    json_obf     TEXT NOT NULL,
    updated_unix INTEGER NOT NULL
);
"#;

const PRAGMAS_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA cache_size = -2000;
PRAGMA temp_store = MEMORY;
PRAGMA foreign_keys = ON;
"#;

fn db_err(err: rusqlite::Error) -> CoreError {
    CoreError::Database(err.to_string())
}

fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    out.push('%');
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => {
                for lower in ch.to_lowercase() {
                    out.push(lower);
                }
            }
        }
    }
    out.push('%');
    out
}

fn row_to_server(row: &Row<'_>) -> rusqlite::Result<ServerNode> {
    let port_raw: i64 = row.get(6)?;
    let protocol_str: String = row.get(7)?;
    let ping_raw: Option<i64> = row.get(8)?;
    let speed_raw: Option<f64> = row.get(9)?;
    let load_raw: Option<i64> = row.get(10)?;
    let fav_raw: i64 = row.get(11)?;
    let media_ready_raw: i64 = row.get(16)?;

    let port = u16::try_from(port_raw).unwrap_or(0);
    let protocol = ProtocolKind::from_str_lossy(&protocol_str).unwrap_or(ProtocolKind::WireGuard);
    let ping_ms = ping_raw.and_then(|v| u32::try_from(v).ok());
    let speed_mbps = speed_raw.map(|v| v as f32);
    let load_pct = load_raw.and_then(|v| u8::try_from(v).ok());

    Ok(ServerNode {
        id: row.get(0)?,
        name: row.get(1)?,
        country_code: row.get(2)?,
        country_name: row.get(3)?,
        city: row.get(4)?,
        host: row.get(5)?,
        port,
        protocol,
        ping_ms,
        speed_mbps,
        load_pct,
        is_favorite: fav_raw != 0,
        source: row.get(12)?,
        raw_config: row.get(13)?,
        public_key: row.get(14)?,
        last_checked_unix: row.get(15)?,
        media_ready: media_ready_raw != 0,
    })
}

fn xor_obfuscate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut block_idx: u64 = 0;
    for chunk in data.chunks(32) {
        let mut hasher = Sha256::new();
        hasher.update(WARP_OBF_SALT);
        hasher.update(block_idx.to_le_bytes());
        let mask = hasher.finalize();
        for (b, m) in chunk.iter().zip(mask.iter()) {
            out.push(b ^ m);
        }
        block_idx += 1;
    }
    out
}

fn format_timestamp_utc(unix_secs: i64) -> String {
    DateTime::<Utc>::from_timestamp(unix_secs, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| unix_secs.to_string())
}

pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        let is_memory = path == Path::new(":memory:") || path.to_str() == Some(":memory:");
        let conn = if is_memory {
            Connection::open_in_memory().map_err(db_err)?
        } else {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            Connection::open(path).map_err(db_err)?
        };

        conn.execute_batch(PRAGMAS_SQL).map_err(db_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(db_err)?;
        if let Err(err) = conn.execute(
            "ALTER TABLE servers ADD COLUMN media_ready INTEGER NOT NULL DEFAULT 0",
            [],
        ) {
            let msg = err.to_string().to_ascii_lowercase();
            if !msg.contains("duplicate column") {
                return Err(db_err(err));
            }
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn upsert_servers(&self, servers: &[ServerNode]) -> Result<(), CoreError> {
        if servers.is_empty() {
            return Ok(());
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(db_err)?;

        {
            let mut stmt = tx
                .prepare_cached(
                    r#"
                    INSERT INTO servers (
                        id, name, country_code, country_name, city, host, port, protocol,
                        ping_ms, speed_mbps, load_pct, is_favorite, source, raw_config,
                        public_key, last_checked_unix, media_ready
                    ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                        ?9, ?10, ?11, ?12, ?13, ?14,
                        ?15, ?16, ?17
                    )
                    ON CONFLICT(id) DO UPDATE SET
                        name              = excluded.name,
                        country_code      = excluded.country_code,
                        country_name      = excluded.country_name,
                        city              = excluded.city,
                        host              = excluded.host,
                        port              = excluded.port,
                        protocol          = excluded.protocol,
                        ping_ms           = excluded.ping_ms,
                        speed_mbps        = excluded.speed_mbps,
                        load_pct          = excluded.load_pct,
                        source            = excluded.source,
                        raw_config        = excluded.raw_config,
                        public_key        = excluded.public_key,
                        last_checked_unix = excluded.last_checked_unix,
                        media_ready       = excluded.media_ready
                    "#,
                )
                .map_err(db_err)?;

            for node in servers {
                let port_i64 = i64::from(node.port);
                let ping_i64 = node.ping_ms.map(i64::from);
                let speed_f64 = node.speed_mbps.map(f64::from);
                let load_i64 = node.load_pct.map(i64::from);
                let fav_i64 = i64::from(node.is_favorite);
                let media_ready_i64 = i64::from(node.media_ready);

                stmt.execute(params![
                    node.id,
                    node.name,
                    node.country_code,
                    node.country_name,
                    node.city,
                    node.host,
                    port_i64,
                    node.protocol.as_str(),
                    ping_i64,
                    speed_f64,
                    load_i64,
                    fav_i64,
                    node.source,
                    node.raw_config,
                    node.public_key,
                    node.last_checked_unix,
                    media_ready_i64,
                ])
                .map_err(db_err)?;
            }
        }

        tx.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn list_servers(
        &self,
        query: Option<&str>,
        protocol: Option<ProtocolKind>,
    ) -> Result<Vec<ServerNode>, CoreError> {
        let conn = self.lock_conn();
        let like_pattern = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(escape_like_pattern);
        let proto_filter = protocol.as_ref().map(ProtocolKind::as_str);

        let mut stmt = conn
            .prepare_cached(
                r#"
                SELECT
                    id, name, country_code, country_name, city, host, port, protocol,
                    ping_ms, speed_mbps, load_pct, is_favorite, source, raw_config,
                    public_key, last_checked_unix, media_ready
                FROM servers
                WHERE (?1 IS NULL OR (
                    LOWER(name) LIKE ?1 ESCAPE '\'
                    OR LOWER(country_code) LIKE ?1 ESCAPE '\'
                    OR LOWER(country_name) LIKE ?1 ESCAPE '\'
                    OR LOWER(city) LIKE ?1 ESCAPE '\'
                    OR LOWER(host) LIKE ?1 ESCAPE '\'
                ))
                  AND (?2 IS NULL OR protocol = ?2)
                ORDER BY is_favorite DESC, media_ready DESC, COALESCE(ping_ms, 99999) ASC, country_code ASC
                "#,
            )
            .map_err(db_err)?;

        let rows = stmt
            .query_map(params![like_pattern, proto_filter], row_to_server)
            .map_err(db_err)?;

        let mut result = Vec::new();
        for row in rows {
            result.push(row.map_err(db_err)?);
        }
        Ok(result)
    }

    pub fn get_server(&self, id: &str) -> Result<Option<ServerNode>, CoreError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare_cached(
                r#"
                SELECT
                    id, name, country_code, country_name, city, host, port, protocol,
                    ping_ms, speed_mbps, load_pct, is_favorite, source, raw_config,
                    public_key, last_checked_unix, media_ready
                FROM servers
                WHERE id = ?1
                LIMIT 1
                "#,
            )
            .map_err(db_err)?;

        stmt.query_row(params![id], row_to_server)
            .optional()
            .map_err(db_err)
    }

    pub fn prune_dead_bootstrap_servers(&self, dead_hosts: &[&str]) -> Result<usize, CoreError> {
        if dead_hosts.is_empty() {
            return Ok(0);
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(db_err)?;
        let mut deleted = 0usize;
        {
            let mut stmt = tx
                .prepare_cached(
                    "DELETE FROM servers WHERE source = 'public-bootstrap' AND host = ?1",
                )
                .map_err(db_err)?;
            for host in dead_hosts {
                deleted += stmt.execute(params![host]).map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(deleted)
    }

    pub fn toggle_favorite(&self, server_id: &str) -> Result<bool, CoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(db_err)?;

        let current: Option<i64> = tx
            .query_row(
                "SELECT is_favorite FROM servers WHERE id = ?1",
                params![server_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;

        let Some(current_val) = current else {
            return Err(CoreError::Database(format!(
                "server not found: {server_id}"
            )));
        };

        let next_bool = current_val == 0;
        let next_int = i64::from(next_bool);

        tx.execute(
            "UPDATE servers SET is_favorite = ?1 WHERE id = ?2",
            params![next_int, server_id],
        )
        .map_err(db_err)?;

        tx.commit().map_err(db_err)?;
        Ok(next_bool)
    }

    pub fn get_settings(&self) -> Result<AppSettings, CoreError> {
        let conn = self.lock_conn();
        let raw_json: Option<String> = conn
            .query_row("SELECT json FROM settings WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(db_err)?;

        match raw_json {
            Some(json) => serde_json::from_str::<AppSettings>(&json)
                .map_err(|err| CoreError::Parse(format!("invalid settings json: {err}"))),
            None => Ok(AppSettings::default()),
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), CoreError> {
        let json = serde_json::to_string(settings)
            .map_err(|err| CoreError::Parse(format!("failed to serialize settings: {err}")))?;
        let now = Utc::now().timestamp();

        let conn = self.lock_conn();
        conn.execute(
            r#"
            INSERT INTO settings (id, json, updated_unix)
            VALUES (1, ?1, ?2)
            ON CONFLICT(id) DO UPDATE SET
                json         = excluded.json,
                updated_unix = excluded.updated_unix
            "#,
            params![json, now],
        )
        .map_err(db_err)?;

        Ok(())
    }

    pub fn append_log(&self, level: &str, target: &str, message: &str) -> Result<(), CoreError> {
        let now = Utc::now().timestamp();
        let conn = self.lock_conn();

        conn.execute(
            "INSERT INTO local_logs (timestamp_unix, level, target, message) VALUES (?1, ?2, ?3, ?4)",
            params![now, level, target, message],
        )
        .map_err(db_err)?;

        conn.execute(
            r#"
            DELETE FROM local_logs
            WHERE id <= (
                SELECT id FROM local_logs
                ORDER BY id DESC
                LIMIT 1 OFFSET ?1
            )
            "#,
            params![MAX_LOG_ROWS],
        )
        .map_err(db_err)?;

        Ok(())
    }

    pub fn list_logs(&self, limit: usize) -> Result<Vec<LogEntry>, CoreError> {
        let conn = self.lock_conn();
        let limit_i64 = i64::try_from(limit).unwrap_or(MAX_LOG_ROWS);

        let mut stmt = conn
            .prepare_cached(
                r#"
                SELECT id, timestamp_unix, level, target, message
                FROM local_logs
                ORDER BY id DESC
                LIMIT ?1
                "#,
            )
            .map_err(db_err)?;

        let rows = stmt
            .query_map(params![limit_i64], |row| {
                Ok(LogEntry {
                    id: row.get(0)?,
                    timestamp_unix: row.get(1)?,
                    level: row.get(2)?,
                    target: row.get(3)?,
                    message: row.get(4)?,
                })
            })
            .map_err(db_err)?;

        let mut entries = Vec::new();
        for row in rows {
            entries.push(row.map_err(db_err)?);
        }
        Ok(entries)
    }

    pub fn export_logs(&self) -> Result<String, CoreError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare_cached(
                r#"
                SELECT id, timestamp_unix, level, target, message
                FROM local_logs
                ORDER BY id ASC
                "#,
            )
            .map_err(db_err)?;

        let rows = stmt
            .query_map([], |row| {
                Ok(LogEntry {
                    id: row.get(0)?,
                    timestamp_unix: row.get(1)?,
                    level: row.get(2)?,
                    target: row.get(3)?,
                    message: row.get(4)?,
                })
            })
            .map_err(db_err)?;

        let mut out = String::new();
        for row in rows {
            let entry = row.map_err(db_err)?;
            let ts = format_timestamp_utc(entry.timestamp_unix);
            out.push('[');
            out.push_str(&ts);
            out.push_str("] [");
            out.push_str(&entry.level);
            out.push_str("] ");
            out.push_str(&entry.target);
            out.push_str(": ");
            out.push_str(&entry.message);
            out.push('\n');
        }
        Ok(out)
    }

    pub fn clear_logs(&self) -> Result<(), CoreError> {
        let conn = self.lock_conn();
        conn.execute("DELETE FROM local_logs", []).map_err(db_err)?;
        Ok(())
    }

    pub fn get_update_state(&self) -> Result<Option<UpdateState>, CoreError> {
        let conn = self.lock_conn();
        conn.query_row(
            r#"
            SELECT
                current_version_code,
                current_version_name,
                last_check_unix,
                last_remote_version_code,
                last_remote_version_name
            FROM update_state
            WHERE id = 1
            "#,
            [],
            |row| {
                let current_code_raw: i64 = row.get(0)?;
                let remote_code_raw: Option<i64> = row.get(3)?;
                Ok(UpdateState {
                    current_version_code: u32::try_from(current_code_raw).unwrap_or(0),
                    current_version_name: row.get(1)?,
                    last_check_unix: row.get(2)?,
                    last_remote_version_code: remote_code_raw.and_then(|v| u32::try_from(v).ok()),
                    last_remote_version_name: row.get(4)?,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    pub fn save_update_state(&self, state: &UpdateState) -> Result<(), CoreError> {
        let current_code_i64 = i64::from(state.current_version_code);
        let remote_code_i64 = state.last_remote_version_code.map(i64::from);

        let conn = self.lock_conn();
        conn.execute(
            r#"
            INSERT INTO update_state (
                id,
                current_version_code,
                current_version_name,
                last_check_unix,
                last_remote_version_code,
                last_remote_version_name
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(id) DO UPDATE SET
                current_version_code     = excluded.current_version_code,
                current_version_name     = excluded.current_version_name,
                last_check_unix          = excluded.last_check_unix,
                last_remote_version_code = excluded.last_remote_version_code,
                last_remote_version_name = excluded.last_remote_version_name
            "#,
            params![
                current_code_i64,
                state.current_version_name,
                state.last_check_unix,
                remote_code_i64,
                state.last_remote_version_name,
            ],
        )
        .map_err(db_err)?;

        Ok(())
    }

    pub fn save_warp_profile(&self, profile: &WarpProfile) -> Result<(), CoreError> {
        let mut json_bytes = serde_json::to_vec(profile)
            .map_err(|err| CoreError::Parse(format!("failed to serialize warp profile: {err}")))?;
        let obf_bytes = xor_obfuscate(&json_bytes);
        json_bytes.zeroize();
        let json_obf = general_purpose::STANDARD.encode(obf_bytes);
        let now = Utc::now().timestamp();

        let conn = self.lock_conn();
        conn.execute(
            r#"
            INSERT INTO warp_profile (id, json_obf, updated_unix)
            VALUES (1, ?1, ?2)
            ON CONFLICT(id) DO UPDATE SET
                json_obf     = excluded.json_obf,
                updated_unix = excluded.updated_unix
            "#,
            params![json_obf, now],
        )
        .map_err(db_err)?;

        Ok(())
    }

    pub fn load_warp_profile(&self) -> Result<Option<WarpProfile>, CoreError> {
        let conn = self.lock_conn();
        let raw_obf: Option<String> = conn
            .query_row(
                "SELECT json_obf FROM warp_profile WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;

        let Some(encoded) = raw_obf else {
            return Ok(None);
        };
        let obf_bytes = general_purpose::STANDARD
            .decode(encoded.trim())
            .map_err(|err| CoreError::Parse(format!("invalid warp profile encoding: {err}")))?;
        let mut plain_bytes = xor_obfuscate(&obf_bytes);
        let parsed = serde_json::from_slice::<WarpProfile>(&plain_bytes)
            .map_err(|err| CoreError::Parse(format!("invalid warp profile payload: {err}")));
        plain_bytes.zeroize();
        parsed.map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DnsProtocol;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_server(
        id: &str,
        name: &str,
        cc: &str,
        protocol: ProtocolKind,
        ping_ms: Option<u32>,
        is_favorite: bool,
    ) -> ServerNode {
        ServerNode {
            id: id.to_string(),
            name: name.to_string(),
            country_code: cc.to_string(),
            country_name: match cc {
                "DE" => "Germany".to_string(),
                "NL" => "Netherlands".to_string(),
                "JP" => "Japan".to_string(),
                _ => cc.to_string(),
            },
            city: "TestCity".to_string(),
            host: format!("{id}.example.invalid"),
            port: 51820,
            protocol,
            ping_ms,
            speed_mbps: Some(250.5),
            load_pct: Some(22),
            is_favorite,
            source: "unit-test".to_string(),
            raw_config: "vless://00000000-0000-0000-0000-000000000000@example.invalid:443#t"
                .to_string(),
            public_key: Some("pk_test".to_string()),
            last_checked_unix: 1_700_000_000,
            media_ready: false,
        }
    }

    #[test]
    fn opens_in_memory_and_returns_defaults() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let settings = db.get_settings().unwrap();
        assert!(settings.kill_switch);
        assert!(settings.block_ipv6);
        assert_eq!(settings.preferred_protocol, ProtocolKind::WireGuard);
        assert!(db.list_servers(None, None).unwrap().is_empty());
    }

    #[test]
    fn opens_temp_file_with_wal_mode() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("blueguard_db_test_{nonce}"));
        let db_path = dir.join("nested").join("blueguard.db");

        let db = Database::open(&db_path).unwrap();
        let mode: String = {
            let conn = db.lock_conn();
            conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_preserves_favorite_flag() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let s1 = sample_server(
            "node-1",
            "Frankfurt 1",
            "DE",
            ProtocolKind::WireGuard,
            Some(40),
            false,
        );
        db.upsert_servers(&[s1]).unwrap();

        let fav = db.toggle_favorite("node-1").unwrap();
        assert!(fav);

        let updated = sample_server(
            "node-1",
            "Frankfurt 1 Updated",
            "DE",
            ProtocolKind::WireGuard,
            Some(25),
            false,
        );
        db.upsert_servers(&[updated]).unwrap();

        let fetched = db.get_server("node-1").unwrap().unwrap();
        assert_eq!(fetched.name, "Frankfurt 1 Updated");
        assert_eq!(fetched.ping_ms, Some(25));
        assert!(fetched.is_favorite);
    }

    #[test]
    fn list_servers_filters_and_orders_correctly() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let s_nl = sample_server(
            "nl-1",
            "Amsterdam WG",
            "NL",
            ProtocolKind::WireGuard,
            Some(30),
            false,
        );
        let s_de = sample_server(
            "de-1",
            "Berlin VLESS",
            "DE",
            ProtocolKind::Vless,
            Some(80),
            false,
        );
        let s_jp = sample_server(
            "jp-1",
            "Tokyo WG",
            "JP",
            ProtocolKind::WireGuard,
            Some(150),
            false,
        );
        let s_none = sample_server(
            "de-2",
            "Munich SS",
            "DE",
            ProtocolKind::Shadowsocks,
            None,
            false,
        );

        db.upsert_servers(&[s_nl, s_de, s_jp, s_none]).unwrap();
        assert!(db.toggle_favorite("jp-1").unwrap());

        let all = db.list_servers(None, None).unwrap();
        let ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["jp-1", "nl-1", "de-1", "de-2"]);

        let wg_only = db
            .list_servers(None, Some(ProtocolKind::WireGuard))
            .unwrap();
        assert_eq!(wg_only.len(), 2);

        let search_de = db.list_servers(Some("germany"), None).unwrap();
        assert_eq!(search_de.len(), 2);

        let sql_injection_attempt = db.list_servers(Some("' OR '1'='1"), None).unwrap();
        assert!(sql_injection_attempt.is_empty());

        let wildcard_escape = db.list_servers(Some("100%"), None).unwrap();
        assert!(wildcard_escape.is_empty());
    }

    #[test]
    fn settings_roundtrip() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let settings = AppSettings {
            auto_connect: true,
            split_tunneling: true,
            split_excluded_apps: vec!["steam.exe".to_string()],
            split_excluded_domains: vec!["local.lan".to_string()],
            preferred_protocol: ProtocolKind::Vless,
            dns_protocol: DnsProtocol::DoT,
            dns_primary: "1.1.1.1:853".to_string(),
            ..AppSettings::default()
        };

        db.save_settings(&settings).unwrap();
        let loaded = db.get_settings().unwrap();

        assert!(loaded.auto_connect);
        assert!(loaded.split_tunneling);
        assert_eq!(loaded.split_excluded_apps, vec!["steam.exe".to_string()]);
        assert_eq!(loaded.split_excluded_domains, vec!["local.lan".to_string()]);
        assert_eq!(loaded.preferred_protocol, ProtocolKind::Vless);
        assert_eq!(loaded.dns_protocol, DnsProtocol::DoT);
        assert_eq!(loaded.dns_primary, "1.1.1.1:853");
    }

    #[test]
    fn log_append_export_and_clear() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        db.append_log("INFO", "blueguard::test", "engine ready")
            .unwrap();
        db.append_log("WARN", "blueguard::dns", "fallback engaged")
            .unwrap();

        let listed = db.list_logs(10).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].level, "WARN");

        let exported = db.export_logs().unwrap();
        assert!(exported.contains("[INFO] blueguard::test: engine ready"));
        assert!(exported.contains("[WARN] blueguard::dns: fallback engaged"));

        db.clear_logs().unwrap();
        assert!(db.export_logs().unwrap().is_empty());
    }

    #[test]
    fn toggle_favorite_missing_server_errors() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let res = db.toggle_favorite("does-not-exist");
        assert!(matches!(res, Err(CoreError::Database(_))));
    }

    #[test]
    fn prune_dead_bootstrap_removes_only_matching_bootstrap_rows() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let mut dead_boot = sample_server(
            "dead-1",
            "Dead Bootstrap",
            "NL",
            ProtocolKind::Shadowsocks,
            Some(999),
            false,
        );
        dead_boot.source = "public-bootstrap".to_string();
        dead_boot.host = "104.16.63.239".to_string();

        let mut live_boot = sample_server(
            "live-1",
            "Live Bootstrap",
            "US",
            ProtocolKind::Vless,
            Some(132),
            false,
        );
        live_boot.source = "public-bootstrap".to_string();
        live_boot.host = "47.253.226.114".to_string();

        let mut user_import = sample_server(
            "manual-1",
            "User Imported",
            "NL",
            ProtocolKind::Shadowsocks,
            Some(120),
            false,
        );
        user_import.source = "manual-import".to_string();
        user_import.host = "104.16.63.239".to_string();

        db.upsert_servers(&[dead_boot, live_boot, user_import])
            .unwrap();

        let pruned = db
            .prune_dead_bootstrap_servers(&["104.16.63.239", "47.254.144.142", "198.100.154.175"])
            .unwrap();
        assert_eq!(pruned, 1);

        let remaining: Vec<String> = db
            .list_servers(None, None)
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert!(remaining.contains(&"live-1".to_string()));
        assert!(remaining.contains(&"manual-1".to_string()));
        assert!(!remaining.contains(&"dead-1".to_string()));
    }

    #[test]
    fn update_state_roundtrip() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        assert!(db.get_update_state().unwrap().is_none());

        let initial = UpdateState {
            current_version_code: 20,
            current_version_name: "1.3.4".to_string(),
            last_check_unix: 1_735_000_000,
            last_remote_version_code: Some(21),
            last_remote_version_name: Some("1.4.0".to_string()),
        };
        db.save_update_state(&initial).unwrap();
        assert_eq!(db.get_update_state().unwrap(), Some(initial));

        let updated = UpdateState {
            current_version_code: 21,
            current_version_name: "1.4.0".to_string(),
            last_check_unix: 1_735_003_600,
            last_remote_version_code: None,
            last_remote_version_name: None,
        };
        db.save_update_state(&updated).unwrap();
        assert_eq!(db.get_update_state().unwrap(), Some(updated));
    }

    #[test]
    fn warp_profile_roundtrip_and_obfuscation() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        assert!(db.load_warp_profile().unwrap().is_none());

        let secret_key = general_purpose::STANDARD.encode([42u8; 32]);
        let profile = WarpProfile {
            private_key_b64: secret_key.clone(),
            public_key_b64: general_purpose::STANDARD.encode([7u8; 32]),
            client_id_b64: general_purpose::STANDARD.encode([11, 22, 33]),
            reserved: [11, 22, 33],
            endpoint_host: "engage.cloudflareclient.com".to_string(),
            endpoint_port: 2408,
            address_v4: "172.16.0.2".to_string(),
            address_v6: Some("2606:4700:110::2".to_string()),
            peer_public_key_b64: general_purpose::STANDARD.encode([9u8; 32]),
            created_unix: 1_735_000_000,
        };

        db.save_warp_profile(&profile).unwrap();
        let stored_raw: String = {
            let conn = db.lock_conn();
            conn.query_row(
                "SELECT json_obf FROM warp_profile WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert!(!stored_raw.contains(&secret_key));

        let loaded = db.load_warp_profile().unwrap().unwrap();
        assert_eq!(loaded.private_key_b64, secret_key);
        assert_eq!(loaded.reserved, [11, 22, 33]);
        assert_eq!(loaded.endpoint_port, 2408);
    }

    #[test]
    fn list_servers_prioritizes_media_ready_after_favorites() {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let fast_plain = sample_server(
            "fast",
            "Fast Plain",
            "DE",
            ProtocolKind::Vless,
            Some(20),
            false,
        );
        let mut media = sample_server(
            "media",
            "Media Ready",
            "NL",
            ProtocolKind::WireGuard,
            Some(90),
            false,
        );
        media.media_ready = true;
        let fav = sample_server(
            "fav",
            "Favorite Slow",
            "JP",
            ProtocolKind::OpenVpn,
            Some(200),
            true,
        );

        db.upsert_servers(&[fast_plain, media, fav]).unwrap();
        let all = db.list_servers(None, None).unwrap();
        let ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["fav", "media", "fast"]);
    }
}
