// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.slf4j.LoggerFactory
import rockgel.server.db.Db
import java.time.Clock
import java.time.Instant
import kotlin.system.exitProcess
import kotlin.time.Duration.Companion.hours

private val log = LoggerFactory.getLogger("rockgel")

/**
 *   rockgel-server            start the server (migrates the database first)
 *   rockgel-server migrate    only migrate the database
 *   rockgel-server cleanup [--now=2027-05-01T00:00:00Z]
 *                             run the clean-up once, optionally as if it were another time
 */
fun main(args: Array<String>) {
    val config = Config.fromEnvironment()
    val db = Db.connect(config.databaseUrl, config.databaseUser, config.databasePassword, config.databasePoolSize)
    db.migrate()

    when (args.firstOrNull() ?: "serve") {
        "serve" -> serve(config, db)
        "migrate" -> println("Database is up to date.")
        "cleanup" -> {
            val now = args.firstOrNull { it.startsWith("--now=") }?.removePrefix("--now=")?.let(Instant::parse)
                ?: Instant.now()
            println("Clean-up as of $now: ${Cleanup(db).run(now)}")
        }
        else -> {
            System.err.println("Usage: rockgel-server [serve | migrate | cleanup [--now=<ISO instant>]]")
            exitProcess(2)
        }
    }
    db.close()
}

private fun serve(config: Config, db: Db) {
    val deps = Deps(db, Clock.systemUTC(), maxBackupTransfers = config.maxBackupTransfers)
    val server = embeddedServer(Netty, port = config.port, host = config.host) {
        rockgel(deps)
        launch {
            val cleanup = Cleanup(db)
            while (true) {
                try {
                    log.info("Clean-up: {}", cleanup.run(Instant.now()))
                } catch (e: Exception) {
                    log.warn("Clean-up failed: {}", e.javaClass.simpleName)
                }
                delay(1.hours)
            }
        }
    }
    log.info("Rockgel server {} listening on {}:{}", BuildInfo.VERSION, config.host, config.port)
    log.info(
        "Memory: max heap {} MB, {} database connections, {} backup transfers at once",
        Runtime.getRuntime().maxMemory() / (1024 * 1024), config.databasePoolSize, config.maxBackupTransfers,
    )
    server.start(wait = true)
}
