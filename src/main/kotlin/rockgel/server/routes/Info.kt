// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server.routes

import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.serialization.Serializable
import rockgel.server.BuildInfo
import rockgel.server.Limits

@Serializable
data class InfoBody(
    val service: String,
    val apiVersion: Int,
    val serverVersion: String,
    val maxBackupBytes: Long,
    val maxMessageBytes: Long,
    val backupsKept: Int,
    val requestsPerMinute: Int,
    val source: String,
)

/** Lets the apps check that an address runs a compatible Rockgel server before saving it (R11.11b). */
fun Route.infoRoutes() {
    get("/v1/info") {
        call.respond(
            InfoBody(
                service = "rockgel-server",
                apiVersion = Limits.API_VERSION,
                serverVersion = BuildInfo.VERSION,
                maxBackupBytes = Limits.MAX_BACKUP_BYTES,
                maxMessageBytes = Limits.MAX_MESSAGE_BYTES,
                backupsKept = Limits.BACKUPS_KEPT,
                requestsPerMinute = Limits.REQUESTS_PER_MINUTE,
                source = BuildInfo.SOURCE_URL,
            ),
        )
    }
    get("/") {
        call.respondText("Rockgel server. API: /v1/info. Source: ${BuildInfo.SOURCE_URL}\n")
    }
}
