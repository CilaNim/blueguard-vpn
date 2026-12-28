use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Returns the current process resident set size in mebibytes.
pub fn current_rss_mb() -> f32 {
    platform_rss_mb()
}

#[cfg(target_os = "windows")]
fn platform_rss_mb() -> f32 {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: GetCurrentProcess returns a pseudo-handle valid for the calling process.
    // PROCESS_MEMORY_COUNTERS is a plain-old-data struct initialized with zeroed bytes and exact `cb`.
    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
        pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb);
        if ok != 0 {
            (pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)) as f32
        } else {
            0.0
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn platform_rss_mb() -> f32 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        if let Some(mb) = parse_proc_status_vm_rss_mb(&status) {
            return mb;
        }
    }
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(mb) = parse_proc_statm_rss_mb(&statm, 4096) {
            return mb;
        }
    }
    0.0
}

#[cfg(target_os = "ios")]
fn platform_rss_mb() -> f32 {
    use std::mem::{size_of, zeroed};

    // Frozen Darwin XNU ABI from <mach/task_info.h>. Declared locally so iOS builds
    // stay warning-free and independent of `libc` 0.2 Mach re-export differences.
    #[repr(C)]
    #[allow(dead_code)]
    struct TimeValue {
        seconds: i32,
        microseconds: i32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MachTaskBasicInfo {
        virtual_size: u64,
        resident_size: u64,
        resident_size_max: u64,
        user_time: TimeValue,
        system_time: TimeValue,
        policy: i32,
        suspend_count: i32,
    }

    const MACH_TASK_BASIC_INFO: u32 = 20;
    const KERN_SUCCESS: i32 = 0;

    extern "C" {
        static mach_task_self_: u32;
        fn task_info(
            target_task: u32,
            flavor: u32,
            task_info_out: *mut i32,
            task_info_out_cnt: *mut u32,
        ) -> i32;
    }

    // SAFETY: `MachTaskBasicInfo` is a 48-byte POD struct matching Darwin's
    // `mach_task_basic_info` layout. `count` counts `natural_t` (4-byte) words.
    unsafe {
        let mut info: MachTaskBasicInfo = zeroed();
        let mut count = (size_of::<MachTaskBasicInfo>() / size_of::<u32>()) as u32;
        let kr = task_info(
            mach_task_self_,
            MACH_TASK_BASIC_INFO,
            (&mut info as *mut MachTaskBasicInfo).cast::<i32>(),
            &mut count,
        );
        if kr == KERN_SUCCESS {
            (info.resident_size as f64 / (1024.0 * 1024.0)) as f32
        } else {
            0.0
        }
    }
}

#[cfg(not(any(
    target_os = "windows",
    target_os = "linux",
    target_os = "android",
    target_os = "ios"
)))]
fn platform_rss_mb() -> f32 {
    0.0
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn parse_proc_status_vm_rss_mb(status_text: &str) -> Option<f32> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some((kb / 1024.0) as f32);
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn parse_proc_statm_rss_mb(statm_text: &str, page_size_bytes: u64) -> Option<f32> {
    let resident_pages: u64 = statm_text.split_whitespace().nth(1)?.parse().ok()?;
    let bytes = resident_pages.saturating_mul(page_size_bytes);
    Some((bytes as f64 / (1024.0 * 1024.0)) as f32)
}

#[derive(Debug)]
struct RateState {
    last_sample: Instant,
    last_tx: u64,
    last_rx: u64,
    tx_bps: u64,
    rx_bps: u64,
}

impl Default for RateState {
    fn default() -> Self {
        Self {
            last_sample: Instant::now(),
            last_tx: 0,
            last_rx: 0,
            tx_bps: 0,
            rx_bps: 0,
        }
    }
}

/// Lock-free byte counters with elapsed-time rate computation.
#[derive(Debug)]
pub struct TrafficCounters {
    pub tx_total: AtomicU64,
    pub rx_total: AtomicU64,
    rate_state: Mutex<RateState>,
}

impl Default for TrafficCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficCounters {
    pub fn new() -> Self {
        Self {
            tx_total: AtomicU64::new(0),
            rx_total: AtomicU64::new(0),
            rate_state: Mutex::new(RateState::default()),
        }
    }

    pub fn add_tx(&self, bytes: u64) {
        self.tx_total.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_rx(&self, bytes: u64) {
        self.rx_total.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn reset(&self) {
        self.tx_total.store(0, Ordering::Relaxed);
        self.rx_total.store(0, Ordering::Relaxed);
        let mut guard = self
            .rate_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = RateState::default();
    }

    /// Returns `(tx_bps, rx_bps, tx_total_bytes, rx_total_bytes)`.
    pub fn snapshot_rates(&self) -> (u64, u64, u64, u64) {
        let tx = self.tx_total.load(Ordering::Relaxed);
        let rx = self.rx_total.load(Ordering::Relaxed);

        let mut guard = self
            .rate_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let now = Instant::now();
        let elapsed_secs = now.duration_since(guard.last_sample).as_secs_f64();

        if elapsed_secs >= 0.25 {
            let delta_tx = tx.saturating_sub(guard.last_tx);
            let delta_rx = rx.saturating_sub(guard.last_rx);
            guard.tx_bps = ((delta_tx as f64) / elapsed_secs).round().max(0.0) as u64;
            guard.rx_bps = ((delta_rx as f64) / elapsed_secs).round().max(0.0) as u64;
            guard.last_tx = tx;
            guard.last_rx = rx;
            guard.last_sample = now;
        }

        (guard.tx_bps, guard.rx_bps, tx, rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parses_proc_status_and_statm() {
        let status = "Name:\tblueguard\nVmPeak:\t42000 kB\nVmRSS:\t24576 kB\n";
        let mb = parse_proc_status_vm_rss_mb(status).unwrap();
        assert!((mb - 24.0).abs() < 0.01);

        let statm = "10240 4096 1024 512 0 2048 0";
        let mb_statm = parse_proc_statm_rss_mb(statm, 4096).unwrap();
        assert!((mb_statm - 16.0).abs() < 0.01);
    }

    #[test]
    fn traffic_counters_compute_rates_and_reset() {
        let counters = TrafficCounters::new();
        counters.add_tx(1024);
        counters.add_rx(2048);
        std::thread::sleep(Duration::from_millis(280));

        let (tx_bps, rx_bps, tx_total, rx_total) = counters.snapshot_rates();
        assert_eq!(tx_total, 1024);
        assert_eq!(rx_total, 2048);
        assert!(tx_bps > 0);
        assert!(rx_bps > 0);

        counters.reset();
        let (tx_bps2, rx_bps2, tx_total2, rx_total2) = counters.snapshot_rates();
        assert_eq!((tx_bps2, rx_bps2, tx_total2, rx_total2), (0, 0, 0, 0));
    }
}
