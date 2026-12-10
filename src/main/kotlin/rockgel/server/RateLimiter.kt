// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.http.HttpStatusCode
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * At most [limit] requests per minute per credential (R11.8d), counted in fixed one-minute windows.
 * Counters live only in memory, are keyed by a hash of the credential (never an IP address), and are
 * dropped as soon as their window ends.
 */
class RateLimiter(private val limit: Int, private val clock: Clock) {
    private class Window(val start: Long) { val count = AtomicInteger() }
    private val windows = ConcurrentHashMap<String, Window>()
    @Volatile private var lastSweep = 0L

    fun check(credential: String) {
        val minute = clock.millis() / 60_000
        sweep(minute)
        val w = windows.compute(credential) { _, old -> if (old == null || old.start != minute) Window(minute) else old }!!
        if (w.count.incrementAndGet() > limit) {
            throw ApiException(HttpStatusCode.TooManyRequests, "more than $limit requests a minute")
        }
    }

    private fun sweep(minute: Long) {
        if (minute == lastSweep) return
        lastSweep = minute
        windows.entries.removeIf { it.value.start != minute }
    }
}
