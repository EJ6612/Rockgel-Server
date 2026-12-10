// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.server.application.ApplicationCall
import rockgel.server.db.Db
import java.time.Clock

/** What the routes need. Tests pass their own clock and limiter. */
class Deps(
    val db: Db,
    val clock: Clock,
    val rateLimiter: RateLimiter = RateLimiter(Limits.REQUESTS_PER_MINUTE, clock),
) {
    /**
     * Counts the request against its key's rate limit, then returns SHA-256 of the key.
     * A missing or malformed key gives 401 (R11.8d). Whether the key is known is checked later,
     * inside the request's transaction.
     */
    fun authenticate(call: ApplicationCall): ByteArray {
        val text = Keys.bearerText(call) ?: unauthorized()
        rateLimit("key", text)
        return Keys.bearerHash(call) ?: unauthorized()
    }

    /** Rate-limits by a credential other than a bearer key (an invite token). Only a hash is kept. */
    fun rateLimit(kind: String, credential: String) {
        rateLimiter.check(kind + ":" + Keys.encode(Keys.sha256(credential.toByteArray())))
    }
}
