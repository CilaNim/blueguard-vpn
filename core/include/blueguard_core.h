#ifndef BLUEGUARD_CORE_H
#define BLUEGUARD_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Frees a UTF-8 C string returned by any `blueguard_ios_*` function.
 * Safe to call with NULL.
 */
void blueguard_ios_free_string(char *ptr);

/**
 * Returns the cross-platform reconnect delay in milliseconds (3000 ms).
 */
uint64_t blueguard_ios_reconnect_delay_ms(void);

/**
 * Returns the current process resident set size (RSS) in MiB on iOS.
 */
float blueguard_ios_rss_mb(void);

/**
 * Returns the iOS NetworkExtension hard memory ceiling in MiB (50.0 MiB).
 */
float blueguard_ios_memory_limit_mb(void);

/**
 * Creates a WireGuard packet engine from a standard `.conf` UTF-8 string.
 *
 * Returns a positive engine handle (> 0) on success, or -1 on error.
 * On failure, if `out_error` is non-NULL, it receives a heap-allocated UTF-8
 * error message that the caller must release with `blueguard_ios_free_string`.
 */
int32_t blueguard_ios_engine_create(const char *wg_conf_utf8, char **out_error);

/**
 * Destroys an engine handle created by `blueguard_ios_engine_create`.
 * Safe to call with an unknown or already-destroyed handle.
 */
void blueguard_ios_engine_destroy(int32_t handle);

/**
 * Encapsulates an outbound plaintext IPv4/IPv6 packet into a WireGuard UDP datagram.
 *
 * Returns:
 *   > 0 : bytes written to `out_ptr`
 *     0 : no datagram produced
 *    -1 : invalid argument / null pointer / panic
 *    -2 : invalid or destroyed engine handle
 *    -3 : WireGuard engine error
 *    -4 : output buffer too small (`out_cap` < required bytes)
 */
int32_t blueguard_ios_encapsulate(
    int32_t handle,
    const uint8_t *in_ptr,
    size_t in_len,
    uint8_t *out_ptr,
    size_t out_cap
);

/**
 * Decapsulates an inbound WireGuard UDP datagram into a plaintext IP packet.
 *
 * On success returning > 0, if `out_ip_version` is non-NULL it is set to 4 or 6.
 * Handshake/keepalive replies are queued internally and must be drained via
 * `blueguard_ios_poll_tx`.
 *
 * Returns:
 *   > 0 : plaintext IP bytes written to `out_ptr`
 *     0 : packet consumed (handshake / keepalive / control)
 *    -1 : invalid argument / null pointer / panic
 *    -2 : invalid or destroyed engine handle
 *    -3 : WireGuard engine error
 *    -4 : output buffer too small (`out_cap` < required bytes)
 */
int32_t blueguard_ios_decapsulate(
    int32_t handle,
    const uint8_t *in_ptr,
    size_t in_len,
    uint8_t *out_ptr,
    size_t out_cap,
    uint8_t *out_ip_version
);

/**
 * Drains one queued outbound WireGuard UDP packet (e.g. handshake response).
 * If the buffer is too small (-4), the packet remains queued.
 *
 * Returns:
 *   > 0 : bytes written to `out_ptr`
 *     0 : transmit queue is empty
 *    -1 : invalid argument / null pointer / panic
 *    -2 : invalid or destroyed engine handle
 *    -4 : output buffer too small (`out_cap` < required bytes)
 */
int32_t blueguard_ios_poll_tx(int32_t handle, uint8_t *out_ptr, size_t out_cap);

/**
 * Advances WireGuard timers and optionally produces a keepalive or handshake packet.
 *
 * Returns:
 *   > 0 : bytes written to `out_ptr`
 *     0 : no timer packet due
 *    -1 : invalid argument / null pointer / panic
 *    -2 : invalid or destroyed engine handle
 *    -4 : output buffer too small (`out_cap` < required bytes)
 */
int32_t blueguard_ios_update_timers(int32_t handle, uint8_t *out_ptr, size_t out_cap);

/**
 * Checks for an update manifest using a shared single-threaded Tokio runtime.
 * If `version_url_utf8` is NULL or empty, the default configured URL is used.
 *
 * Returns a heap-allocated UTF-8 JSON string:
 *   {"available":true,"manifest":{...}}
 *   {"available":false}
 *   {"error":"..."}
 * Caller must release the returned string with `blueguard_ios_free_string`.
 */
char *blueguard_ios_check_update_json(
    uint32_t current_version_code,
    const char *version_url_utf8
);

/**
 * Parses comma/whitespace-separated IPv4 CIDR or bare IP entries into a JSON
 * array of route objects suitable for `NEIPv4Route`:
 *   [{"address":"192.168.0.0","mask":"255.255.0.0"}]
 *
 * Caller must release the returned string with `blueguard_ios_free_string`.
 */
char *blueguard_ios_excluded_routes_json(const char *csv_utf8);

#ifdef __cplusplus
}
#endif

#endif /* BLUEGUARD_CORE_H */
