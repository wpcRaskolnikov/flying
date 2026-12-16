package com.plugin.ble

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class BleScanPolicyTest {
    private val policy = BleScanPolicy()

    @Test
    fun switchingAppsDoesNotBypassTheRollingQuota() {
        repeat(5) {
            policy.resetFailures()
            assertEquals(0L, policy.reserve(it * 1_000L))
        }
        policy.resetFailures()
        assertEquals(25_000L, policy.reserve(5_000))
        assertEquals(0L, policy.reserve(30_000))
        assertEquals(1_000L, policy.reserve(30_000))
    }

    @Test
    fun retriesBackOffAndStopEvenAcrossQuotaWindows() {
        var now = 0L
        for (wait in listOf(1_000L, 2_000L, 4_000L, 8_000L, 16_000L)) {
            assertEquals(0L, policy.reserve(now))
            policy.failed(now)
            assertEquals(wait, policy.reserve(now))
            now += wait
        }
        assertEquals(0L, policy.reserve(now))
        policy.failed(now)
        assertNull(policy.reserve(now + 60_000))
        policy.resetFailures()
        assertEquals(0L, policy.reserve(now + 60_000))
    }

    @Test
    fun platformThrottleWaitsAFullWindowAndUnsupportedScansDoNotRetry() {
        policy.failed(1_000, throttled = true)
        assertEquals(30_000L, policy.reserve(1_000))
        assertEquals(0L, policy.reserve(31_000))
        policy.failed(31_000, retryable = false)
        assertNull(policy.reserve(61_000))
    }
}
