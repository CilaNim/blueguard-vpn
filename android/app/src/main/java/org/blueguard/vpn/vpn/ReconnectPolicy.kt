package org.blueguard.vpn.vpn

object ReconnectPolicy {
    const val RECONNECT_DELAY_MS: Long = 3_000L

    fun shouldAutoReconnect(
        excludedAppInForeground: Boolean,
        userDisconnectRequested: Boolean
    ): Boolean = !excludedAppInForeground && !userDisconnectRequested

    fun nextReconnectDelayMs(
        excludedAppInForeground: Boolean,
        userDisconnectRequested: Boolean
    ): Long? = if (shouldAutoReconnect(excludedAppInForeground, userDisconnectRequested)) {
        RECONNECT_DELAY_MS
    } else {
        null
    }
}
