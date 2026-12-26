package org.blueguard.vpn.vpn

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale

/**
 * Lightweight local-only diagnostic ring buffer (no telemetry, never uploaded).
 * Captures VpnService lifecycle, sing-box warnings/errors, HTTP 204 health check,
 * TX/RX deltas, and app auto-pause events so Settings -> Export Logs shows real causes.
 */
object VpnDiagnostics {
    private const val MAX_LINES = 200
    private const val LOG_FILE_NAME = "vpn_diag.log"

    private val lock = Any()
    private val lines = ArrayDeque<String>(MAX_LINES)
    private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)
    private val secretRegex = Regex(
        "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|PrivateKey\\s*=\\s*\\S+)",
        RegexOption.IGNORE_CASE
    )

    fun log(context: Context?, tag: String, message: String) {
        val safeMsg = secretRegex.replace(message.trim().take(240), "<hidden>")
        val entry = synchronized(lock) {
            val ts = timeFormat.format(Date())
            val line = "[$ts][$tag] $safeMsg"
            if (lines.size >= MAX_LINES) {
                lines.removeFirst()
            }
            lines.addLast(line)
            line
        }
        if (context != null) {
            appendToFile(context, entry)
        }
    }

    fun dump(context: Context?): String {
        synchronized(lock) {
            if (lines.isNotEmpty()) {
                return lines.joinToString("\n")
            }
        }
        if (context == null) return ""
        return try {
            val file = File(context.filesDir, LOG_FILE_NAME)
            if (file.exists()) {
                file.readLines(Charsets.UTF_8).takeLast(MAX_LINES).joinToString("\n")
            } else {
                ""
            }
        } catch (_: Throwable) {
            ""
        }
    }

    fun clear(context: Context?) {
        synchronized(lock) {
            lines.clear()
        }
        if (context != null) {
            try {
                File(context.filesDir, LOG_FILE_NAME).delete()
            } catch (_: Throwable) {
            }
        }
    }

    private fun appendToFile(context: Context, line: String) {
        try {
            val file = File(context.filesDir, LOG_FILE_NAME)
            if (file.exists() && file.length() > 64_000L) {
                val tail = file.readLines(Charsets.UTF_8).takeLast(MAX_LINES / 2)
                file.writeText(tail.joinToString("\n") + "\n", Charsets.UTF_8)
            }
            file.appendText(line + "\n", Charsets.UTF_8)
        } catch (_: Throwable) {
        }
    }
}
