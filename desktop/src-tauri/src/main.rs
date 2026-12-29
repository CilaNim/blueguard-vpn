#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod updater_win;

use std::sync::Arc;
use std::time::Duration;

use blueguard_core::updater::{PlatformAsset, UpdateState, VersionManifest};
use blueguard_core::{
    AppSettings, BlueGuardEngine, ProtocolKind, RefreshProgress, ServerNode, TunnelSnapshot,
};
use serde::Serialize;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::mpsc;

const CURRENT_VERSION_CODE: u32 = 23;
const CURRENT_VERSION_NAME: &str = "1.3.7";

#[derive(Clone)]
struct AppState(Arc<BlueGuardEngine>);

#[derive(Debug, Clone, Serialize)]
struct AppVersionInfo {
    version_code: u32,
    version_name: String,
}

#[tauri::command]
fn get_snapshot(state: State<'_, AppState>) -> TunnelSnapshot {
    state.0.snapshot()
}

#[tauri::command]
fn list_servers(
    state: State<'_, AppState>,
    query: Option<String>,
    protocol: Option<String>,
) -> Result<Vec<ServerNode>, String> {
    let parsed_protocol = protocol.as_deref().and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") || trimmed == "Все" {
            None
        } else {
            ProtocolKind::from_str_lossy(trimmed)
        }
    });
    let normalized_query = query
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    state
        .0
        .list_servers(normalized_query, parsed_protocol)
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn refresh_servers(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<ServerNode>, String> {
    let engine = Arc::clone(&state.0);
    let (tx, mut rx) = mpsc::channel::<RefreshProgress>(32);
    let app_handle = app.clone();

    let forward_task = tokio::spawn(async move {
        while let Some(progress) = rx.recv().await {
            let _ = app_handle.emit("refresh-progress", &progress);
        }
    });

    let result = engine.refresh_servers(Some(tx)).await;
    let _ = forward_task.await;
    result.map_err(|err| err.to_string())
}

#[tauri::command]
fn import_config(state: State<'_, AppState>, raw: String) -> Result<Vec<ServerNode>, String> {
    state.0.import_config(&raw).map_err(|err| err.to_string())
}

#[tauri::command]
fn toggle_favorite(state: State<'_, AppState>, server_id: String) -> Result<bool, String> {
    state
        .0
        .toggle_favorite(&server_id)
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn connect_server(
    state: State<'_, AppState>,
    server_id: String,
) -> Result<TunnelSnapshot, String> {
    state
        .0
        .connect(&server_id, None)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn disconnect_vpn(state: State<'_, AppState>) -> Result<TunnelSnapshot, String> {
    state.0.disconnect().await.map_err(|err| err.to_string())
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    state.0.get_settings().map_err(|err| err.to_string())
}

#[tauri::command]
fn save_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<(), String> {
    state
        .0
        .save_settings(&settings)
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn export_logs(state: State<'_, AppState>) -> Result<String, String> {
    state.0.export_logs().map_err(|err| err.to_string())
}

#[tauri::command]
fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    state.0.clear_logs().map_err(|err| err.to_string())
}

#[tauri::command]
fn get_app_version() -> AppVersionInfo {
    AppVersionInfo {
        version_code: CURRENT_VERSION_CODE,
        version_name: CURRENT_VERSION_NAME.to_string(),
    }
}

#[tauri::command]
fn get_update_state(state: State<'_, AppState>) -> Result<Option<UpdateState>, String> {
    state.0.get_update_state().map_err(|err| err.to_string())
}

#[tauri::command]
async fn check_for_update(state: State<'_, AppState>) -> Result<Option<VersionManifest>, String> {
    state
        .0
        .check_for_update(CURRENT_VERSION_CODE, CURRENT_VERSION_NAME, None)
        .await
        .map_err(|err| err.to_string())
}

fn sanitize_version_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() || cleaned.contains("..") || cleaned.trim_matches('.').is_empty() {
        "latest".to_string()
    } else {
        cleaned
    }
}

#[tauri::command]
async fn download_and_apply_update(
    app: AppHandle,
    state: State<'_, AppState>,
    asset_url: String,
    expected_sha256: String,
    version_name: String,
) -> Result<String, String> {
    let trimmed_url = asset_url.trim();
    if !trimmed_url.starts_with("https://") {
        return Err("URL обновления должен использовать HTTPS".to_string());
    }

    let trimmed_sha = expected_sha256.trim().to_ascii_lowercase();
    if trimmed_sha.len() != 64 || !trimmed_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Некорректная контрольная сумма SHA-256".to_string());
    }

    let asset = PlatformAsset {
        url: trimmed_url.to_string(),
        sha256: trimmed_sha,
    };

    let dest_dir = std::env::temp_dir().join("blueguard-updates");
    let safe_version = sanitize_version_name(&version_name);
    let filename = format!("BlueGuard-{safe_version}.exe");

    let engine = Arc::clone(&state.0);
    let app_for_progress = app.clone();
    let downloaded_path = engine
        .download_update(&asset, &dest_dir, &filename, move |pct| {
            let _ = app_for_progress.emit("update-progress", pct);
        })
        .await
        .map_err(|err| err.to_string())?;

    // Disconnect cleanly before replacing the running executable so Kill Switch rules are removed.
    let _ = engine.disconnect().await;

    updater_win::apply_windows_update(&downloaded_path)?;

    let app_for_exit = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        app_for_exit.exit(0);
    });

    Ok(downloaded_path.to_string_lossy().to_string())
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn setup_tray(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    let show_item = MenuItem::with_id(app, "show", "Показать", true, None::<&str>)?;
    let disconnect_item = MenuItem::with_id(app, "disconnect", "Отключить", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &disconnect_item, &quit_item])?;

    let mut tray_builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("BlueGuard VPN")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "disconnect" => {
                if let Some(state) = app.try_state::<AppState>() {
                    let engine = Arc::clone(&state.0);
                    tauri::async_runtime::spawn(async move {
                        let _ = engine.disconnect().await;
                    });
                }
            }
            "quit" => {
                if let Some(state) = app.try_state::<AppState>() {
                    let engine = Arc::clone(&state.0);
                    let app_handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = engine.disconnect().await;
                        app_handle.exit(0);
                    });
                } else {
                    app.exit(0);
                }
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(icon);
    }

    tray_builder.build(app)?;
    Ok(())
}

fn main() {
    let run_result = tauri::Builder::default()
        .setup(|app| {
            updater_win::cleanup_old_binaries();

            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            let db_path = data_dir.join("blueguard.db");

            let engine = Arc::new(BlueGuardEngine::new(&db_path)?);
            let _ = engine.record_installed_version(CURRENT_VERSION_CODE, CURRENT_VERSION_NAME);
            app.manage(AppState(engine));

            if let Err(err) = setup_tray(app.handle()) {
                eprintln!("BlueGuard tray setup failed: {err}");
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            list_servers,
            refresh_servers,
            import_config,
            toggle_favorite,
            connect_server,
            disconnect_vpn,
            get_settings,
            save_settings,
            export_logs,
            clear_logs,
            get_app_version,
            get_update_state,
            check_for_update,
            download_and_apply_update,
        ])
        .run(tauri::generate_context!());

    if let Err(err) = run_result {
        eprintln!("BlueGuard desktop failed to run: {err}");
        std::process::exit(1);
    }
}
