// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server.routes

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.sync.withPermit
import kotlinx.serialization.Serializable
import rockgel.server.Deps
import rockgel.server.KeyKind
import rockgel.server.Limits
import rockgel.server.badRequest
import rockgel.server.db.query
import rockgel.server.db.queryOne
import rockgel.server.db.update
import rockgel.server.notFound
import rockgel.server.receiveBytesLimited
import rockgel.server.registerKey
import rockgel.server.requireKey
import rockgel.server.tooLarge
import io.ktor.server.request.contentLength
import java.util.UUID

const val BACKUP_FORMAT_HEADER = "Rockgel-Backup-Format"

@Serializable
data class BackupInfo(val id: String, val createdAt: String, val sizeBytes: Int, val formatVersion: Int)

@Serializable
data class BackupList(val backups: List<BackupInfo>)

/** Cloud backups (R11.7, R11.8a): upload, list, download, delete. */
fun Route.backupRoutes(deps: Deps) {
    val db = deps.db
    val clock = deps.clock

    post("/v1/backups") {
        val key = deps.authenticate(call)
        val format = call.request.headers[BACKUP_FORMAT_HEADER]?.toIntOrNull()
            ?.takeIf { it in 1..1_000_000 } ?: badRequest("missing $BACKUP_FORMAT_HEADER header")
        // Refuse an oversized backup at once, without waiting for a transfer slot.
        call.request.contentLength()?.let { if (it > Limits.MAX_BACKUP_BYTES) tooLarge(Limits.MAX_BACKUP_BYTES) }
        deps.backupTransfers.withPermit {
            val data = call.receiveBytesLimited(Limits.MAX_BACKUP_BYTES)
            if (data.isEmpty()) badRequest("empty backup")
            val info = db.tx { c ->
                // The first upload with a new key registers it (no accounts: R11.7f).
                c.registerKey(key, KeyKind.BACKUP, clock)
                val id = UUID.randomUUID()
                val now = clock.instant()
                c.update(
                    "INSERT INTO backups (id, key_hash, created_at, size_bytes, format_version, data) VALUES (?, ?, ?, ?, ?, ?)",
                    id, key, now, data.size, format, data,
                )
                // Keep only the newest five (R11.9a).
                c.update(
                    """
                    DELETE FROM backups WHERE key_hash = ? AND id NOT IN (
                        SELECT id FROM backups WHERE key_hash = ? ORDER BY seq DESC LIMIT ?)
                    """.trimIndent(),
                    key, key, Limits.BACKUPS_KEPT,
                )
                BackupInfo(id.toString(), now.toString(), data.size, format)
            }
            call.respond(HttpStatusCode.Created, info)
        }
    }

    get("/v1/backups") {
        val key = deps.authenticate(call)
        val list = db.tx { c ->
            c.requireKey(key, KeyKind.BACKUP, clock)
            c.query(
                "SELECT id, created_at, size_bytes, format_version FROM backups WHERE key_hash = ? ORDER BY seq DESC",
                key,
            ) { rs ->
                BackupInfo(
                    rs.getObject(1, UUID::class.java).toString(),
                    rs.getTimestamp(2).toInstant().toString(),
                    rs.getInt(3),
                    rs.getInt(4),
                )
            }
        }
        call.respond(BackupList(list))
    }

    get("/v1/backups/{id}") {
        val key = deps.authenticate(call)
        val id = parseUuid(call.parameters["id"])
        deps.backupTransfers.withPermit {
            val found = db.tx { c ->
                c.requireKey(key, KeyKind.BACKUP, clock)
                c.queryOne("SELECT data, format_version FROM backups WHERE key_hash = ? AND id = ?", key, id) { rs ->
                    rs.getBytes(1) to rs.getInt(2)
                }
            } ?: notFound("no such backup")
            call.response.header(BACKUP_FORMAT_HEADER, found.second.toString())
            call.respondBytes(found.first, ContentType.Application.OctetStream)
        }
    }

    delete("/v1/backups/{id}") {
        val key = deps.authenticate(call)
        val id = parseUuid(call.parameters["id"])
        val deleted = db.tx { c ->
            c.requireKey(key, KeyKind.BACKUP, clock)
            c.update("DELETE FROM backups WHERE key_hash = ? AND id = ?", key, id)
        }
        if (deleted == 0) notFound("no such backup")
        call.respond(HttpStatusCode.NoContent)
    }

    // "Delete all my cloud backups" (R11.7d). The key stays known, so a later list gives an empty list.
    delete("/v1/backups") {
        val key = deps.authenticate(call)
        db.tx { c ->
            c.requireKey(key, KeyKind.BACKUP, clock)
            c.update("DELETE FROM backups WHERE key_hash = ?", key)
        }
        call.respond(HttpStatusCode.NoContent)
    }
}

private fun parseUuid(text: String?): UUID =
    try { UUID.fromString(text) } catch (_: Exception) { notFound("no such backup") }
