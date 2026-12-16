package com.plugin.ble

/** Accessed under BlePlugin's lifecycle mutex. Times are monotonic milliseconds. */
internal class BleScanPolicy {
    private val starts = ArrayDeque<Long>()
    private var failures = 0
    private var retryAt = 0L

    // A visibility change can end a retry cycle, but must not reset Android's scan quota.
    fun resetFailures() {
        failures = 0
        retryAt = 0L
    }

    fun failed(now: Long, throttled: Boolean = false, retryable: Boolean = true) {
        failures = if (retryable) failures + 1 else MAX_RETRIES + 1
        if (failures <= MAX_RETRIES) {
            retryAt = now + if (throttled) WINDOW_MS else (1_000L shl (failures - 1))
        }
    }

    /** Returns null to stop retrying, a positive delay to wait, or zero to reserve a start. */
    fun reserve(now: Long): Long? {
        if (failures > MAX_RETRIES) return null
        while (starts.isNotEmpty() && now - starts.first() >= WINDOW_MS) starts.removeFirst()
        val quotaAt = if (starts.size >= MAX_STARTS) starts.first() + WINDOW_MS else 0L
        val wait = maxOf(quotaAt, retryAt) - now
        if (wait > 0) return wait
        starts.addLast(now)
        return 0
    }

    private companion object {
        const val WINDOW_MS = 30_000L
        const val MAX_STARTS = 5
        const val MAX_RETRIES = 5
    }
}
