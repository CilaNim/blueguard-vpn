#![cfg(target_os = "ios")]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::{Mutex, OnceLock};

use libc::c_char;

use crate::ios_engine::{
    check_update_json, excluded_routes_json, IosPacketEngine, IOS_EXT_MEMORY_LIMIT_MB,
};
use crate::metrics::current_rss_mb;
use crate::tunnel::RECONNECT_DELAY_MS;

const ERR_INVALID_ARG: i32 = -1;
const ERR_INVALID_HANDLE: i32 = -2;
const ERR_ENGINE: i32 = -3;
const ERR_BUFFER_TOO_SMALL: i32 = -4;

struct EngineRegistry {
    next_handle: i32,
    engines: HashMap<i32, IosPacketEngine>,
}

impl EngineRegistry {
    fn new() -> Self {
        Self {
            next_handle: 1,
            engines: HashMap::new(),
        }
    }

    fn insert(&mut self, engine: IosPacketEngine) -> Option<i32> {
        let start = if self.next_handle > 0 {
            self.next_handle
        } else {
            1
        };
        let mut candidate = start;
        loop {
            if candidate > 0 && !self.engines.contains_key(&candidate) {
                self.engines.insert(candidate, engine);
                self.next_handle = candidate.checked_add(1).unwrap_or(1);
                return Some(candidate);
            }
            candidate = candidate.checked_add(1).unwrap_or(1);
            if candidate == start {
                return None;
            }
        }
    }
}

static REGISTRY: OnceLock<Mutex<EngineRegistry>> = OnceLock::new();

fn registry() -> &'static Mutex<EngineRegistry> {
    REGISTRY.get_or_init(|| Mutex::new(EngineRegistry::new()))
}

fn into_c_string(value: String) -> *mut c_char {
    match CString::new(value) {
        Ok(cs) => cs.into_raw(),
        Err(_) => match CString::new(r#"{"error":"interior NUL byte in output"}"#) {
            Ok(fallback) => fallback.into_raw(),
            Err(_) => ptr::null_mut(),
        },
    }
}

fn write_error(out_error: *mut *mut c_char, message: &str) {
    if out_error.is_null() {
        return;
    }
    // SAFETY: Caller guarantees non-null `out_error` points to writable `*mut c_char`.
    unsafe {
        *out_error = into_c_string(message.to_string());
    }
}

fn read_c_str(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null UTF-8 pointer".to_string());
    }
    // SAFETY: Caller guarantees non-null `ptr` is a valid NUL-terminated C string.
    let c_str = unsafe { CStr::from_ptr(ptr) };
    c_str
        .to_str()
        .map(ToOwned::to_owned)
        .map_err(|err| format!("invalid UTF-8 string: {err}"))
}

fn read_bytes<'a>(in_ptr: *const u8, in_len: usize) -> Result<&'a [u8], i32> {
    if in_len == 0 {
        return Ok(&[]);
    }
    if in_ptr.is_null() {
        return Err(ERR_INVALID_ARG);
    }
    // SAFETY: Caller guarantees `in_ptr` is valid for reading `in_len` bytes.
    Ok(unsafe { std::slice::from_raw_parts(in_ptr, in_len) })
}

fn copy_packet(packet: &[u8], out_ptr: *mut u8, out_cap: usize) -> i32 {
    if packet.len() > out_cap || packet.len() > i32::MAX as usize {
        return ERR_BUFFER_TOO_SMALL;
    }
    if !packet.is_empty() {
        if out_ptr.is_null() {
            return ERR_INVALID_ARG;
        }
        // SAFETY: Caller guarantees `out_ptr` is valid for writing `out_cap >= packet.len()`
        // bytes and does not overlap with the Rust-owned packet buffer.
        unsafe {
            ptr::copy_nonoverlapping(packet.as_ptr(), out_ptr, packet.len());
        }
    }
    packet.len() as i32
}

#[no_mangle]
pub extern "C" fn blueguard_ios_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` must originate from `CString::into_raw` returned by this library.
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }));
}

#[no_mangle]
pub extern "C" fn blueguard_ios_reconnect_delay_ms() -> u64 {
    catch_unwind(|| RECONNECT_DELAY_MS).unwrap_or(RECONNECT_DELAY_MS)
}

#[no_mangle]
pub extern "C" fn blueguard_ios_rss_mb() -> f32 {
    catch_unwind(current_rss_mb).unwrap_or(0.0)
}

#[no_mangle]
pub extern "C" fn blueguard_ios_memory_limit_mb() -> f32 {
    catch_unwind(|| IOS_EXT_MEMORY_LIMIT_MB).unwrap_or(IOS_EXT_MEMORY_LIMIT_MB)
}

#[no_mangle]
pub extern "C" fn blueguard_ios_engine_create(
    wg_conf_utf8: *const c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if !out_error.is_null() {
        // SAFETY: Caller guarantees non-null `out_error` points to writable `*mut c_char`.
        unsafe {
            *out_error = ptr::null_mut();
        }
    }

    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<i32, String> {
        let conf = read_c_str(wg_conf_utf8)?;
        let engine = IosPacketEngine::new(&conf).map_err(|err| err.to_string())?;
        let mut guard = registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .insert(engine)
            .ok_or_else(|| "engine handle table full".to_string())
    }));

    match outcome {
        Ok(Ok(handle)) => handle,
        Ok(Err(err)) => {
            write_error(out_error, &err);
            ERR_INVALID_ARG
        }
        Err(_) => {
            write_error(out_error, "native panic intercepted in engine_create");
            ERR_INVALID_ARG
        }
    }
}

#[no_mangle]
pub extern "C" fn blueguard_ios_engine_destroy(handle: i32) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let mut guard = registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = guard.engines.remove(&handle);
    }));
}

#[no_mangle]
pub extern "C" fn blueguard_ios_encapsulate(
    handle: i32,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> i32 {
        let input = match read_bytes(in_ptr, in_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let mut guard = registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(engine) = guard.engines.get_mut(&handle) else {
            return ERR_INVALID_HANDLE;
        };
        match engine.handle_outbound_ip(input) {
            Ok(Some(packet)) => copy_packet(&packet, out_ptr, out_cap),
            Ok(None) => 0,
            Err(_) => ERR_ENGINE,
        }
    }));

    outcome.unwrap_or(ERR_INVALID_ARG)
}

#[no_mangle]
pub extern "C" fn blueguard_ios_decapsulate(
    handle: i32,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
    out_ip_version: *mut u8,
) -> i32 {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> i32 {
        if !out_ip_version.is_null() {
            // SAFETY: Caller guarantees non-null `out_ip_version` points to writable `u8`.
            unsafe {
                *out_ip_version = 0;
            }
        }
        let input = match read_bytes(in_ptr, in_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let mut guard = registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(engine) = guard.engines.get_mut(&handle) else {
            return ERR_INVALID_HANDLE;
        };
        match engine.handle_inbound_udp(input) {
            Ok(Some((ip_version, packet))) => {
                let written = copy_packet(&packet, out_ptr, out_cap);
                if written > 0 && !out_ip_version.is_null() {
                    // SAFETY: Caller guarantees non-null `out_ip_version` points to writable `u8`.
                    unsafe {
                        *out_ip_version = ip_version;
                    }
                }
                written
            }
            Ok(None) => 0,
            Err(_) => ERR_ENGINE,
        }
    }));

    outcome.unwrap_or(ERR_INVALID_ARG)
}

#[no_mangle]
pub extern "C" fn blueguard_ios_poll_tx(handle: i32, out_ptr: *mut u8, out_cap: usize) -> i32 {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> i32 {
        let mut guard = registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(engine) = guard.engines.get_mut(&handle) else {
            return ERR_INVALID_HANDLE;
        };
        let Some(next_len) = engine.peek_tx_len() else {
            return 0;
        };
        if next_len > out_cap || next_len > i32::MAX as usize {
            return ERR_BUFFER_TOO_SMALL;
        }
        if next_len > 0 && out_ptr.is_null() {
            return ERR_INVALID_ARG;
        }
        match engine.poll_tx() {
            Some(packet) => copy_packet(&packet, out_ptr, out_cap),
            None => 0,
        }
    }));

    outcome.unwrap_or(ERR_INVALID_ARG)
}

#[no_mangle]
pub extern "C" fn blueguard_ios_update_timers(
    handle: i32,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> i32 {
        let mut guard = registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(engine) = guard.engines.get_mut(&handle) else {
            return ERR_INVALID_HANDLE;
        };
        match engine.update_timers() {
            Some(packet) => copy_packet(&packet, out_ptr, out_cap),
            None => 0,
        }
    }));

    outcome.unwrap_or(ERR_INVALID_ARG)
}

#[no_mangle]
pub extern "C" fn blueguard_ios_check_update_json(
    current_version_code: u32,
    version_url_utf8: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> String {
        let url_opt = if version_url_utf8.is_null() {
            None
        } else {
            match read_c_str(version_url_utf8) {
                Ok(s) => Some(s),
                Err(err) => return serde_json::json!({ "error": err }).to_string(),
            }
        };
        check_update_json(current_version_code, url_opt.as_deref())
    }));

    let payload = outcome
        .unwrap_or_else(|_| r#"{"error":"native panic intercepted in check_update"}"#.to_string());
    into_c_string(payload)
}

#[no_mangle]
pub extern "C" fn blueguard_ios_excluded_routes_json(csv_utf8: *const c_char) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> String {
        if csv_utf8.is_null() {
            return "[]".to_string();
        }
        let csv = match read_c_str(csv_utf8) {
            Ok(s) => s,
            Err(_) => return "[]".to_string(),
        };
        excluded_routes_json(&csv)
    }));

    let payload = outcome.unwrap_or_else(|_| "[]".to_string());
    into_c_string(payload)
}
