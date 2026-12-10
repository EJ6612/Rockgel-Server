// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.client.HttpClient
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.header
import io.ktor.http.HttpHeaders
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import rockgel.server.db.Db
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

/** A clock tests can move forward. */
class TestClock(var now: Instant = Instant.parse("2027-04-17T12:00:00Z")) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId?): Clock = this
    override fun instant(): Instant = now
    fun advance(d: Duration) { now = now.plus(d) }
}

object TestDb {
    val db: Db by lazy {
        val url = System.getenv("ROCKGEL_TEST_DATABASE_URL").orEmpty().ifBlank {
            error(
                "Set ROCKGEL_TEST_DATABASE_URL to a throwaway PostgreSQL database, " +
                    "e.g. jdbc:postgresql://localhost:5432/rockgel_test?user=rockgel&password=rockgel. " +
                    "scripts/test-db.sh starts one with Docker.",
            )
        }
        Db.connect(url, "", "", poolSize = 4).also { it.migrate() }
    }

    fun reset() = db.txBlocking { c ->
        c.createStatement().use {
            it.execute("TRUNCATE invites, messages, mailbox_readers, mailbox_grants, mailboxes, backups, access_keys")
        }
    }
}

private val random = SecureRandom()
fun randomBytes(n: Int) = ByteArray(n).also(random::nextBytes)
fun newKey(): String = Keys.encode(randomBytes(32))
fun hashOf(key: String): String = Keys.encode(Keys.sha256(Keys.decode(key, 32)!!))
fun newId(): String = Keys.encode(randomBytes(32))
fun newReader(): String = Keys.encode(randomBytes(16))

fun HttpRequestBuilder.bearer(key: String) = header(HttpHeaders.Authorization, "Bearer $key")

/** Runs [block] against a fresh database, a test clock and (by default) a generous rate limit. */
fun rockgelTest(
    clock: TestClock = TestClock(),
    requestsPerMinute: Int = 10_000,
    block: suspend ApplicationTestBuilder.(client: HttpClient, clock: TestClock) -> Unit,
) = testApplication {
    TestDb.reset()
    val deps = Deps(TestDb.db, clock, RateLimiter(requestsPerMinute, clock))
    application { rockgel(deps) }
    block(client, clock)
}
