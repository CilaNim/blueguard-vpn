#![cfg(target_os = "android")]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use tokio::runtime::{Builder, Runtime};

use crate::models::{AppSettings, ProtocolKind};
use crate::updater::PlatformAsset;
use crate::BlueGuardEngine;

static ENGINE: OnceLock<Arc<BlueGuardEngine>> = OnceLock::new();
static RUNTIME: OnceLock<Runtime> = OnceLock::new();

fn error_json(message: &str) -> String {
    serde_json::json!({ "error": message }).to_string()
}

fn get_or_init_runtime() -> Result<&'static Runtime, String> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let built = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|err| format!("failed to build tokio runtime: {err}"))?;
    let _ = RUNTIME.set(built);
    RUNTIME
        .get()
        .ok_or_else(|| "tokio runtime initialization race".to_string())
}

fn get_engine() -> Result<&'static Arc<BlueGuardEngine>, String> {
    ENGINE
        .get()
        .ok_or_else(|| "engine not initialized".to_string())
}

fn read_jstring<'local>(
    env: &mut JNIEnv<'local>,
    input: &JString<'local>,
) -> Result<String, String> {
    env.get_string(input)
        .map(|s| s.into())
        .map_err(|err| format!("failed to read JNI string: {err}"))
}

fn return_jstring<'local>(env: &mut JNIEnv<'local>, value: String) -> jstring {
    match env.new_string(value) {
        Ok(js) => js.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn run_json_call<'local, F>(env: &mut JNIEnv<'local>, f: F) -> jstring
where
    F: FnOnce(&mut JNIEnv<'local>) -> Result<String, String>,
{
    let result = catch_unwind(AssertUnwindSafe(|| f(env)));
    let payload = match result {
        Ok(Ok(json)) => json,
        Ok(Err(err)) => error_json(&err),
        Err(_) => error_json("native panic intercepted in JNI bridge"),
    };
    return_jstring(env, payload)
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_initEngine<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    db_path: JString<'local>,
) -> jboolean {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<bool, String> {
        let path_str = read_jstring(&mut env, &db_path)?;
        let _ = get_or_init_runtime()?;
        if ENGINE.get().is_some() {
            return Ok(true);
        }
        let engine = BlueGuardEngine::new(Path::new(&path_str)).map_err(|e| e.to_string())?;
        let _ = ENGINE.set(Arc::new(engine));
        Ok(ENGINE.get().is_some())
    }));

    match outcome {
        Ok(Ok(true)) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_refreshServersJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    run_json_call(&mut env, |_env| {
        let engine = get_engine()?;
        let rt = get_or_init_runtime()?;
        let servers = rt
            .block_on(engine.refresh_servers(None))
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&servers).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_listServersJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    query: JString<'local>,
    protocol: JString<'local>,
) -> jstring {
    run_json_call(&mut env, |env| {
        let engine = get_engine()?;
        let query_str = read_jstring(env, &query)?;
        let proto_str = read_jstring(env, &protocol)?;

        let q_opt = if query_str.trim().is_empty() {
            None
        } else {
            Some(query_str.as_str())
        };
        let p_opt = if proto_str.trim().is_empty() || proto_str.eq_ignore_ascii_case("ALL") {
            None
        } else {
            ProtocolKind::from_str_lossy(&proto_str)
        };

        let servers = engine
            .list_servers(q_opt, p_opt)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&servers).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_importConfigJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    raw: JString<'local>,
) -> jstring {
    run_json_call(&mut env, |env| {
        let engine = get_engine()?;
        let raw_str = read_jstring(env, &raw)?;
        let nodes = engine.import_config(&raw_str).map_err(|e| e.to_string())?;
        serde_json::to_string(&nodes).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_toggleFavorite<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    server_id: JString<'local>,
) -> jboolean {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<bool, String> {
        let engine = get_engine()?;
        let id_str = read_jstring(&mut env, &server_id)?;
        engine.toggle_favorite(&id_str).map_err(|e| e.to_string())
    }));

    match outcome {
        Ok(Ok(true)) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_startTunnelWithFd<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    server_id: JString<'local>,
    tun_fd: jint,
) -> jstring {
    run_json_call(&mut env, |env| {
        let engine = get_engine()?;
        let rt = get_or_init_runtime()?;
        let id_str = read_jstring(env, &server_id)?;
        let fd_opt = if tun_fd >= 0 { Some(tun_fd) } else { None };
        let snapshot = rt
            .block_on(engine.connect(&id_str, fd_opt))
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&snapshot).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_stopTunnel<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    run_json_call(&mut env, |_env| {
        let engine = get_engine()?;
        let rt = get_or_init_runtime()?;
        let snapshot = rt
            .block_on(engine.disconnect())
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&snapshot).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_getSnapshotJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    run_json_call(&mut env, |_env| {
        let engine = get_engine()?;
        let snapshot = engine.snapshot();
        serde_json::to_string(&snapshot).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_getSettingsJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    run_json_call(&mut env, |_env| {
        let engine = get_engine()?;
        let settings = engine.get_settings().map_err(|e| e.to_string())?;
        serde_json::to_string(&settings).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_saveSettingsJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    settings_json: JString<'local>,
) -> jboolean {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let engine = get_engine()?;
        let json_str = read_jstring(&mut env, &settings_json)?;
        let settings: AppSettings = serde_json::from_str(&json_str).map_err(|e| e.to_string())?;
        engine.save_settings(&settings).map_err(|e| e.to_string())
    }));

    match outcome {
        Ok(Ok(())) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_exportLogs<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    run_json_call(&mut env, |_env| {
        let engine = get_engine()?;
        engine.export_logs().map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_clearLogs<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let engine = get_engine()?;
        engine.clear_logs().map_err(|e| e.to_string())
    }));

    match outcome {
        Ok(Ok(())) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_checkForUpdateJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    current_version_code: jint,
    current_version_name: JString<'local>,
    version_url: JString<'local>,
) -> jstring {
    run_json_call(&mut env, |env| {
        let engine = get_engine()?;
        let rt = get_or_init_runtime()?;
        let code = u32::try_from(current_version_code)
            .map_err(|_| "currentVersionCode must be non-negative".to_string())?;
        let name = read_jstring(env, &current_version_name)?;
        let url = read_jstring(env, &version_url)?;
        let url_opt = if url.trim().is_empty() {
            None
        } else {
            Some(url.as_str())
        };

        let manifest = rt
            .block_on(engine.check_for_update(code, &name, url_opt))
            .map_err(|e| e.to_string())?;

        let payload = match manifest {
            Some(m) => serde_json::json!({ "available": true, "manifest": m }),
            None => serde_json::json!({ "available": false }),
        };
        Ok(payload.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_downloadUpdateWithProgress<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    asset_url: JString<'local>,
    expected_sha256: JString<'local>,
    dest_dir: JString<'local>,
    filename: JString<'local>,
    callback: JObject<'local>,
) -> jstring {
    run_json_call(&mut env, |env| {
        let engine = Arc::clone(get_engine()?);
        let rt = get_or_init_runtime()?;
        let url_str = read_jstring(env, &asset_url)?;
        let sha_str = read_jstring(env, &expected_sha256)?;
        let dest_str = read_jstring(env, &dest_dir)?;
        let file_str = read_jstring(env, &filename)?;
        let has_callback = !callback.is_null();

        let asset = PlatformAsset {
            url: url_str,
            sha256: sha_str,
        };

        // Capacity 128 guarantees every distinct percent step (0..=100) fits without dropping 100.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(128);
        let handle = rt.spawn(async move {
            engine
                .download_update(&asset, Path::new(&dest_str), &file_str, move |pct| {
                    let _ = tx.try_send(pct);
                })
                .await
        });

        while let Some(pct) = rx.blocking_recv() {
            if has_callback {
                let call_res = env.call_method(
                    &callback,
                    "onProgress",
                    "(I)V",
                    &[JValue::Int(jint::from(pct))],
                );
                if call_res.is_err() {
                    let _ = env.exception_clear();
                }
            }
        }

        let path = rt
            .block_on(handle)
            .map_err(|e| format!("download task failed: {e}"))?
            .map_err(|e| e.to_string())?;

        Ok(serde_json::json!({ "path": path.to_string_lossy() }).to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_getUpdateStateJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    run_json_call(&mut env, |_env| {
        let engine = get_engine()?;
        let state = engine.get_update_state().map_err(|e| e.to_string())?;
        serde_json::to_string(&state).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_blueguard_vpn_core_NativeBridge_recordInstalledVersion<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    version_code: jint,
    version_name: JString<'local>,
) -> jboolean {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let engine = get_engine()?;
        let code = u32::try_from(version_code)
            .map_err(|_| "versionCode must be non-negative".to_string())?;
        let name = read_jstring(&mut env, &version_name)?;
        engine
            .record_installed_version(code, &name)
            .map_err(|e| e.to_string())
    }));

    match outcome {
        Ok(Ok(())) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}
