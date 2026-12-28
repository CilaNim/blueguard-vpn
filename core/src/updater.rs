use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::{CACHE_CONTROL, PRAGMA};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use url::{Host, Url};

const FALLBACK_VERSION_JSON_URL: &str = "https://pub-blueguard.r2.dev/version.json";
const USER_AGENT: &str = "BlueGuard-Updater/1.0";
const MANIFEST_TIMEOUT: Duration = Duration::from_secs(10);
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_MANIFEST_BYTES: usize = 1_048_576;

pub const DEFAULT_VERSION_JSON_URL: &str = match option_env!("BLUEGUARD_VERSION_JSON_URL") {
    Some(value) => value,
    None => FALLBACK_VERSION_JSON_URL,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAsset {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionManifest {
    pub version_code: u32,
    pub version_name: String,
    #[serde(default)]
    pub changelog: String,
    #[serde(default)]
    pub android: Option<PlatformAsset>,
    #[serde(default)]
    pub windows: Option<PlatformAsset>,
    #[serde(default)]
    pub ios: Option<PlatformAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    pub current_version_code: u32,
    pub current_version_name: String,
    pub last_check_unix: i64,
    pub last_remote_version_code: Option<u32>,
    pub last_remote_version_name: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("http error: {0}")]
    Http(String),
    #[error("request timed out: {0}")]
    Timeout(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("checksum mismatch: expected {expected}, actual {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("missing asset for platform: {0}")]
    MissingAsset(String),
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[error("database error: {0}")]
    Database(String),
}

pub fn resolve_version_json_url() -> String {
    if let Ok(env_url) = std::env::var("BLUEGUARD_VERSION_JSON_URL") {
        let trimmed = env_url.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    let default_trimmed = DEFAULT_VERSION_JSON_URL.trim();
    if !default_trimmed.is_empty() {
        default_trimmed.to_string()
    } else {
        FALLBACK_VERSION_JSON_URL.to_string()
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn validate_url(raw: &str, allow_loopback_http: bool) -> Result<Url, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UpdateError::InvalidUrl("url must not be empty".to_string()));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|err| UpdateError::InvalidUrl(format!("failed to parse url: {err}")))?;

    if parsed.host_str().is_none() {
        return Err(UpdateError::InvalidUrl(
            "url must contain a host".to_string(),
        ));
    }

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http && is_loopback_host(&parsed) => Ok(parsed),
        other => Err(UpdateError::InvalidUrl(format!(
            "unsupported url scheme '{other}': https is required"
        ))),
    }
}

fn validate_filename(filename: &str) -> Result<(), UpdateError> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
    {
        return Err(UpdateError::InvalidUrl(format!(
            "invalid update filename: {filename}"
        )));
    }

    let mut components = Path::new(filename).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return Err(UpdateError::InvalidUrl(format!(
            "invalid update filename: {filename}"
        )));
    }

    Ok(())
}

fn parse_sha256_hex(raw: &str) -> Result<([u8; 32], String), UpdateError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::InvalidManifest(
            "sha256 must be exactly 64 ASCII hex characters".to_string(),
        ));
    }

    let normalized = trimmed.to_ascii_lowercase();
    let mut decoded = [0u8; 32];
    hex::decode_to_slice(&normalized, &mut decoded).map_err(|err| {
        UpdateError::InvalidManifest(format!("invalid sha256 hex encoding: {err}"))
    })?;
    Ok((decoded, normalized))
}

fn constant_time_eq_32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for (a, b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn map_reqwest_err(err: reqwest::Error) -> UpdateError {
    if err.is_timeout() {
        UpdateError::Timeout(err.to_string())
    } else {
        UpdateError::Http(err.to_string())
    }
}

fn validate_manifest(
    manifest: &VersionManifest,
    allow_loopback_http: bool,
) -> Result<(), UpdateError> {
    if manifest.version_name.trim().is_empty() {
        return Err(UpdateError::InvalidManifest(
            "version_name must not be empty".to_string(),
        ));
    }
    if let Some(asset) = &manifest.android {
        let _ = validate_url(&asset.url, allow_loopback_http)?;
        let _ = parse_sha256_hex(&asset.sha256)?;
    }
    if let Some(asset) = &manifest.windows {
        let _ = validate_url(&asset.url, allow_loopback_http)?;
        let _ = parse_sha256_hex(&asset.sha256)?;
    }
    if let Some(asset) = &manifest.ios {
        let _ = validate_url(&asset.url, allow_loopback_http)?;
        let _ = parse_sha256_hex(&asset.sha256)?;
    }
    Ok(())
}

pub fn parse_manifest(raw_json: &str) -> Result<VersionManifest, UpdateError> {
    let manifest: VersionManifest = serde_json::from_str(raw_json)
        .map_err(|err| UpdateError::InvalidManifest(format!("invalid version.json: {err}")))?;
    if manifest.version_name.trim().is_empty() {
        return Err(UpdateError::InvalidManifest(
            "version_name must not be empty".to_string(),
        ));
    }
    if let Some(asset) = &manifest.android {
        let _ = parse_sha256_hex(&asset.sha256)?;
    }
    if let Some(asset) = &manifest.windows {
        let _ = parse_sha256_hex(&asset.sha256)?;
    }
    if let Some(asset) = &manifest.ios {
        let _ = parse_sha256_hex(&asset.sha256)?;
    }
    Ok(manifest)
}

pub async fn check_for_update(
    current_version_code: u32,
) -> Result<Option<VersionManifest>, UpdateError> {
    let url = resolve_version_json_url();
    check_for_update_from_url(&url, current_version_code).await
}

pub async fn check_for_update_from_url(
    url: &str,
    current_version_code: u32,
) -> Result<Option<VersionManifest>, UpdateError> {
    check_for_update_from_url_inner(url, current_version_code, false).await
}

pub(crate) async fn check_for_update_from_url_inner(
    url: &str,
    current_version_code: u32,
    allow_loopback_http: bool,
) -> Result<Option<VersionManifest>, UpdateError> {
    let parsed_url = validate_url(url, allow_loopback_http)?;
    let client = reqwest::Client::builder()
        .timeout(MANIFEST_TIMEOUT)
        .redirect(Policy::limited(5))
        .user_agent(USER_AGENT)
        .build()
        .map_err(map_reqwest_err)?;

    let response = client
        .get(parsed_url)
        .header(CACHE_CONTROL, "no-cache")
        .header(PRAGMA, "no-cache")
        .send()
        .await
        .map_err(map_reqwest_err)?;

    let _ = validate_url(response.url().as_str(), allow_loopback_http)?;
    let response = response.error_for_status().map_err(map_reqwest_err)?;

    if let Some(len) = response.content_length() {
        if len > MAX_MANIFEST_BYTES as u64 {
            return Err(UpdateError::InvalidManifest(format!(
                "manifest exceeds maximum allowed size ({len} bytes)"
            )));
        }
    }

    let body = response.bytes().await.map_err(map_reqwest_err)?;
    if body.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest(format!(
            "manifest exceeds maximum allowed size ({} bytes)",
            body.len()
        )));
    }

    let manifest: VersionManifest = serde_json::from_slice(&body)
        .map_err(|err| UpdateError::InvalidManifest(format!("invalid version.json: {err}")))?;
    validate_manifest(&manifest, allow_loopback_http)?;

    if manifest.version_code > current_version_code {
        Ok(Some(manifest))
    } else {
        Ok(None)
    }
}

pub async fn download_and_verify<F>(
    asset: &PlatformAsset,
    dest_dir: &Path,
    filename: &str,
    progress_cb: F,
) -> Result<PathBuf, UpdateError>
where
    F: FnMut(u8) + Send,
{
    download_and_verify_inner(asset, dest_dir, filename, false, progress_cb).await
}

async fn stream_response_to_file<F>(
    response: reqwest::Response,
    file: &mut tokio::fs::File,
    total_len: Option<u64>,
    last_pct: &mut u8,
    progress_cb: &mut F,
) -> Result<[u8; 32], UpdateError>
where
    F: FnMut(u8) + Send,
{
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut stream = response.bytes_stream();

    while let Some(item) = tokio::time::timeout(DOWNLOAD_CHUNK_TIMEOUT, stream.next())
        .await
        .map_err(|_| UpdateError::Timeout("download stream stalled".to_string()))?
    {
        let chunk = item.map_err(map_reqwest_err)?;
        file.write_all(&chunk).await?;
        hasher.update(&chunk);
        downloaded = downloaded.saturating_add(chunk.len() as u64);

        if let Some(total) = total_len.filter(|&len| len > 0) {
            let raw_pct = u128::from(downloaded)
                .saturating_mul(100)
                .checked_div(u128::from(total))
                .unwrap_or(0)
                .min(99);
            let pct = u8::try_from(raw_pct).unwrap_or(99);
            if pct > *last_pct {
                *last_pct = pct;
                progress_cb(pct);
            }
        }
    }

    file.flush().await?;
    file.sync_all().await?;

    Ok(hasher.finalize().into())
}

pub(crate) async fn download_and_verify_inner<F>(
    asset: &PlatformAsset,
    dest_dir: &Path,
    filename: &str,
    allow_loopback_http: bool,
    mut progress_cb: F,
) -> Result<PathBuf, UpdateError>
where
    F: FnMut(u8) + Send,
{
    validate_filename(filename)?;
    let parsed_url = validate_url(&asset.url, allow_loopback_http)?;
    let (expected_digest, expected_hex) = parse_sha256_hex(&asset.sha256)?;

    tokio::fs::create_dir_all(dest_dir).await?;
    let final_path = dest_dir.join(filename);
    let tmp_path = dest_dir.join(format!("{filename}.tmp"));

    let client = reqwest::Client::builder()
        .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
        .redirect(Policy::limited(5))
        .user_agent(USER_AGENT)
        .build()
        .map_err(map_reqwest_err)?;

    let response = tokio::time::timeout(DOWNLOAD_CONNECT_TIMEOUT, client.get(parsed_url).send())
        .await
        .map_err(|_| UpdateError::Timeout("download connection timed out".to_string()))?
        .map_err(map_reqwest_err)?;

    let _ = validate_url(response.url().as_str(), allow_loopback_http)?;
    let response = response.error_for_status().map_err(map_reqwest_err)?;
    let total_len = response.content_length();

    let mut file = tokio::fs::File::create(&tmp_path).await?;
    let mut last_pct: u8 = 0;
    progress_cb(0);

    let stream_result = stream_response_to_file(
        response,
        &mut file,
        total_len,
        &mut last_pct,
        &mut progress_cb,
    )
    .await;

    // Close the file handle before removing or renaming (required on Windows).
    drop(file);

    let actual_digest = match stream_result {
        Ok(digest) => digest,
        Err(err) => {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(err);
        }
    };

    if !constant_time_eq_32(&actual_digest, &expected_digest) {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(UpdateError::ChecksumMismatch {
            expected: expected_hex,
            actual: hex::encode(actual_digest),
        });
    }

    if let Err(err) = tokio::fs::rename(&tmp_path, &final_path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(UpdateError::Io(err));
    }

    progress_cb(100);
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}_{nonce}"))
    }

    async fn spawn_http_server(
        responses: Vec<(String, Vec<u8>)>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://127.0.0.1:{}", addr.port());

        let handle = tokio::spawn(async move {
            let mut captured_headers = Vec::new();
            for (content_type, body) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let mut collected = Vec::new();
                loop {
                    let n = socket.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    collected.extend_from_slice(&buf[..n]);
                    if collected.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                captured_headers.push(String::from_utf8_lossy(&collected).into_owned());

                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(header.as_bytes()).await.unwrap();
                socket.write_all(&body).await.unwrap();
                socket.shutdown().await.unwrap();
            }
            captured_headers
        });

        (base_url, handle)
    }

    #[test]
    fn parse_valid_and_invalid_manifests() {
        let valid_sha = "a".repeat(64);
        let full_json = format!(
            r#"{{
                "version_code": 25,
                "version_name": "1.4.0",
                "changelog": "Streaming updates",
                "android": {{ "url": "https://pub-blueguard.r2.dev/app.apk", "sha256": "{valid_sha}" }},
                "windows": {{ "url": "https://pub-blueguard.r2.dev/setup.exe", "sha256": "{}" }},
                "ios": {{ "url": "https://pub-blueguard.r2.dev/BlueGuardVPN.ipa", "sha256": "{valid_sha}" }}
            }}"#,
            valid_sha.to_ascii_uppercase()
        );
        let parsed = parse_manifest(&full_json).unwrap();
        assert_eq!(parsed.version_code, 25);
        assert_eq!(parsed.version_name, "1.4.0");
        assert!(parsed.android.is_some());
        assert!(parsed.windows.is_some());
        assert!(parsed.ios.is_some());

        let minimal_json = r#"{"version_code": 21, "version_name": "1.3.5"}"#;
        let minimal = parse_manifest(minimal_json).unwrap();
        assert_eq!(minimal.version_code, 21);
        assert_eq!(minimal.changelog, "");
        assert!(minimal.android.is_none());
        assert!(minimal.windows.is_none());
        assert!(minimal.ios.is_none());

        assert!(matches!(
            parse_manifest("{not json"),
            Err(UpdateError::InvalidManifest(_))
        ));
        assert!(matches!(
            parse_manifest(r#"{"version_code": 21, "version_name": "   "}"#),
            Err(UpdateError::InvalidManifest(_))
        ));
        assert!(matches!(
            parse_manifest(
                r#"{"version_code": 21, "version_name": "1.3.5", "android": {"url": "https://example.com/a.apk", "sha256": "deadbeef"}}"#
            ),
            Err(UpdateError::InvalidManifest(_))
        ));
        let non_hex = format!("{}z", "a".repeat(63));
        assert!(matches!(
            parse_manifest(&format!(
                r#"{{"version_code": 21, "version_name": "1.3.5", "windows": {{"url": "https://example.com/a.exe", "sha256": "{non_hex}"}}}}"#
            )),
            Err(UpdateError::InvalidManifest(_))
        ));
        assert!(matches!(
            parse_manifest(&format!(
                r#"{{"version_code": 21, "version_name": "1.3.5", "ios": {{"url": "https://example.com/app.ipa", "sha256": "{non_hex}"}}}}"#
            )),
            Err(UpdateError::InvalidManifest(_))
        ));
    }

    #[tokio::test]
    async fn check_for_update_from_url_sends_no_cache_and_compares_versions() {
        let body = serde_json::json!({
            "version_code": 22,
            "version_name": "1.4.0",
            "changelog": "Faster reconnect",
            "android": null,
            "windows": null
        })
        .to_string()
        .into_bytes();

        let (base_url, server) = spawn_http_server(vec![
            ("application/json".to_string(), body.clone()),
            ("application/json".to_string(), body.clone()),
            ("application/json".to_string(), body),
        ])
        .await;
        let manifest_url = format!("{base_url}/version.json");

        let newer = check_for_update_from_url_inner(&manifest_url, 21, true)
            .await
            .unwrap();
        assert_eq!(newer.as_ref().map(|m| m.version_code), Some(22));

        let equal = check_for_update_from_url_inner(&manifest_url, 22, true)
            .await
            .unwrap();
        assert!(equal.is_none());

        let older = check_for_update_from_url_inner(&manifest_url, 23, true)
            .await
            .unwrap();
        assert!(older.is_none());

        let headers = server.await.unwrap();
        assert_eq!(headers.len(), 3);
        for req in headers {
            let lower = req.to_ascii_lowercase();
            assert!(
                lower.contains("cache-control: no-cache"),
                "missing Cache-Control in: {req}"
            );
            assert!(
                lower.contains("pragma: no-cache"),
                "missing Pragma in: {req}"
            );
        }

        let loopback_http = check_for_update_from_url(&manifest_url, 1).await;
        assert!(matches!(loopback_http, Err(UpdateError::InvalidUrl(_))));

        let remote_http = check_for_update_from_url("http://example.com/version.json", 1).await;
        assert!(matches!(remote_http, Err(UpdateError::InvalidUrl(_))));
    }

    #[tokio::test]
    async fn download_and_verify_inner_streams_matching_payload() {
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_sha = hex::encode(Sha256::digest(&payload)).to_ascii_uppercase();

        let (base_url, server) = spawn_http_server(vec![(
            "application/octet-stream".to_string(),
            payload.clone(),
        )])
        .await;

        let dir = unique_temp_dir("blueguard_upd_ok");
        let asset = PlatformAsset {
            url: format!("{base_url}/BlueGuard.bin"),
            sha256: expected_sha,
        };

        let mut progress = Vec::new();
        let final_path = download_and_verify_inner(&asset, &dir, "BlueGuard.bin", true, |pct| {
            progress.push(pct);
        })
        .await
        .unwrap();

        let _ = server.await.unwrap();
        assert_eq!(final_path, dir.join("BlueGuard.bin"));
        assert!(!dir.join("BlueGuard.bin.tmp").exists());
        assert_eq!(tokio::fs::read(&final_path).await.unwrap(), payload);
        assert_eq!(progress.first().copied(), Some(0));
        assert_eq!(progress.last().copied(), Some(100));
        assert!(progress.windows(2).all(|w| w[0] < w[1]));

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn download_and_verify_inner_rejects_tampered_sha_and_deletes_tmp() {
        let payload: Vec<u8> = b"blueguard-tampered-payload".repeat(1024);
        let actual_sha = hex::encode(Sha256::digest(&payload));
        let wrong_sha = "0".repeat(64);

        let (base_url, server) =
            spawn_http_server(vec![("application/octet-stream".to_string(), payload)]).await;

        let dir = unique_temp_dir("blueguard_upd_bad");
        let asset = PlatformAsset {
            url: format!("{base_url}/BlueGuard.bin"),
            sha256: wrong_sha.clone(),
        };

        let res = download_and_verify_inner(&asset, &dir, "BlueGuard.bin", true, |_| {}).await;
        let _ = server.await.unwrap();

        match res {
            Err(UpdateError::ChecksumMismatch { expected, actual }) => {
                assert_eq!(expected, wrong_sha);
                assert_eq!(actual, actual_sha);
            }
            other => panic!("expected ChecksumMismatch, got {other:?}"),
        }
        assert!(!dir.join("BlueGuard.bin.tmp").exists());
        assert!(!dir.join("BlueGuard.bin").exists());

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn production_download_rejects_http_and_path_traversal() {
        let dir = unique_temp_dir("blueguard_upd_guard");
        let asset = PlatformAsset {
            url: "http://127.0.0.1:9999/BlueGuard.bin".to_string(),
            sha256: "a".repeat(64),
        };
        assert!(matches!(
            download_and_verify(&asset, &dir, "BlueGuard.bin", |_| {}).await,
            Err(UpdateError::InvalidUrl(_))
        ));

        let https_asset = PlatformAsset {
            url: "https://pub-blueguard.r2.dev/BlueGuard.bin".to_string(),
            sha256: "a".repeat(64),
        };
        for bad_name in [
            "",
            ".",
            "..",
            "../evil.apk",
            "sub/file.apk",
            "sub\\file.exe",
        ] {
            assert!(matches!(
                download_and_verify_inner(&https_asset, &dir, bad_name, true, |_| {}).await,
                Err(UpdateError::InvalidUrl(_))
            ));
        }

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
