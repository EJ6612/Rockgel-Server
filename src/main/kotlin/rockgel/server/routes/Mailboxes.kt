// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server.routes

import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import io.ktor.server.routing.route
import kotlinx.serialization.Serializable
import rockgel.server.Deps
import rockgel.server.KeyKind
import rockgel.server.Keys
import rockgel.server.Limits
import rockgel.server.badRequest
import rockgel.server.conflict
import rockgel.server.db.query
import rockgel.server.db.queryOne
import rockgel.server.db.update
import rockgel.server.forbidden
import rockgel.server.forgetOrphanSyncKeys
import rockgel.server.keyKind
import rockgel.server.notFound
import rockgel.server.receiveBytesLimited
import rockgel.server.registerKey
import rockgel.server.requireKey
import rockgel.server.today
import java.sql.Connection
import java.time.Clock

enum class Role(val db: String) { OWNER("owner"), WRITER("writer"), READER("reader"), SENDER("sender") }

private val CAN_SEND = setOf(Role.OWNER, Role.WRITER, Role.SENDER)
private val CAN_READ = setOf(Role.OWNER, Role.WRITER, Role.READER)
private val OWNER_ONLY = setOf(Role.OWNER)

@Serializable data class GrantRequest(val role: String)
@Serializable data class SentBody(val seq: Long)
@Serializable data class MessageBody(val seq: Long, val body: String)
@Serializable data class MessageList(val messages: List<MessageBody>, val more: Boolean)
@Serializable data class AckRequest(val reader: String, val upTo: Long)
@Serializable data class ReaderBody(val ackedSeq: Long)

/**
 * Sync mailboxes (R11.4b, R11.8a): send, fetch, acknowledge, plus the bookkeeping the sync protocol
 * needs (who may open a mailbox, and which devices still have to fetch a message).
 */
fun Route.mailboxRoutes(deps: Deps) {
    val db = deps.db
    val clock = deps.clock

    route("/v1/mailboxes/{mailbox}") {

        // Create a mailbox. The caller's key becomes its owner.
        put {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            val created = db.tx { c ->
                c.registerKey(key, KeyKind.SYNC, clock)
                val inserted = c.update(
                    "INSERT INTO mailboxes (id, created_at, last_used_on) VALUES (?, ?, ?) ON CONFLICT (id) DO NOTHING",
                    id, clock.instant(), today(clock),
                )
                if (inserted == 1) {
                    c.update("INSERT INTO mailbox_grants (mailbox_id, key_hash, role) VALUES (?, ?, 'owner')", id, key)
                    true
                } else {
                    if (c.roleOf(id, key) != Role.OWNER) conflict("mailbox already exists")
                    false
                }
            }
            call.respond(if (created) HttpStatusCode.Created else HttpStatusCode.OK)
        }

        // Delete a mailbox and everything in it, e.g. when a member is removed and the group moves (R11.6f).
        delete {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            db.tx { c ->
                c.authorize(id, key, OWNER_ONLY, clock)
                c.update("DELETE FROM mailboxes WHERE id = ?", id)
                c.forgetOrphanSyncKeys()
            }
            call.respond(HttpStatusCode.NoContent)
        }

        // Let another key use this mailbox, e.g. a vendor's key as reader of their vendor mailbox.
        // Only the key's hash is sent; the server never sees the key itself.
        put("/grants/{keyHash}") {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            val other = Keys.decode(call.parameters["keyHash"], 32) ?: badRequest("keyHash must be 32 bytes, base64url")
            val role = call.receive<GrantRequest>().role.let { r -> Role.entries.firstOrNull { it.db == r } }
                ?: badRequest("role must be owner, writer, reader or sender")
            db.tx { c ->
                c.authorize(id, key, OWNER_ONLY, clock)
                if (c.keyKind(other) == KeyKind.BACKUP) conflict("that key is a backup key")
                c.registerKey(other, KeyKind.SYNC, clock)
                c.update(
                    """
                    INSERT INTO mailbox_grants (mailbox_id, key_hash, role) VALUES (?, ?, ?)
                    ON CONFLICT (mailbox_id, key_hash) DO UPDATE SET role = EXCLUDED.role
                    """.trimIndent(),
                    id, other, role.db,
                )
                c.requireAnOwner(id)
            }
            call.respond(HttpStatusCode.NoContent)
        }

        // Take a key's access away, e.g. when a vendor is unlinked (R11.6f).
        delete("/grants/{keyHash}") {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            val other = Keys.decode(call.parameters["keyHash"], 32) ?: badRequest("keyHash must be 32 bytes, base64url")
            db.tx { c ->
                c.authorize(id, key, OWNER_ONLY, clock)
                c.update("DELETE FROM mailbox_grants WHERE mailbox_id = ? AND key_hash = ?", id, other)
                c.requireAnOwner(id)
                c.forgetOrphanSyncKeys()
            }
            call.respond(HttpStatusCode.NoContent)
        }

        // Register a receiving device. It will be sent messages from now on, and messages are kept
        // until every registered device has acknowledged them (R11.9b).
        put("/readers/{reader}") {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            val reader = readerId(call.parameters["reader"])
            val acked = db.tx { c ->
                c.authorize(id, key, CAN_READ, clock)
                c.update(
                    """
                    INSERT INTO mailbox_readers (mailbox_id, reader_id, acked_seq)
                    SELECT id, ?, next_seq - 1 FROM mailboxes WHERE id = ?
                    ON CONFLICT (mailbox_id, reader_id) DO NOTHING
                    """.trimIndent(),
                    reader, id,
                )
                c.queryOne("SELECT acked_seq FROM mailbox_readers WHERE mailbox_id = ? AND reader_id = ?", id, reader) {
                    it.getLong(1)
                }!!
            }
            call.respond(ReaderBody(acked))
        }

        delete("/readers/{reader}") {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            val reader = readerId(call.parameters["reader"])
            db.tx { c ->
                c.authorize(id, key, CAN_READ, clock)
                c.update("DELETE FROM mailbox_readers WHERE mailbox_id = ? AND reader_id = ?", id, reader)
                c.pruneAcknowledged(id)
            }
            call.respond(HttpStatusCode.NoContent)
        }

        // Send one encrypted, signed message.
        post("/messages") {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            val body = call.receiveBytesLimited(Limits.MAX_MESSAGE_BYTES)
            if (body.isEmpty()) badRequest("empty message")
            val seq = db.tx { c ->
                c.authorize(id, key, CAN_SEND, clock)
                val seq = c.queryOne(
                    "UPDATE mailboxes SET next_seq = next_seq + 1 WHERE id = ? RETURNING next_seq - 1", id,
                ) { it.getLong(1) }!!
                c.update(
                    "INSERT INTO messages (mailbox_id, seq, created_at, body) VALUES (?, ?, ?, ?)",
                    id, seq, clock.instant(), body,
                )
                seq
            }
            call.respond(HttpStatusCode.Created, SentBody(seq))
        }

        // Fetch messages after a sequence number, oldest first. Bodies are base64url.
        get("/messages") {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            val after = call.request.queryParameters["after"]?.toLongOrNull() ?: 0L
            val limit = (call.request.queryParameters["limit"]?.toIntOrNull() ?: Limits.MAX_MESSAGES_PER_FETCH)
                .coerceIn(1, Limits.MAX_MESSAGES_PER_FETCH)
            val rows = db.tx { c ->
                c.authorize(id, key, CAN_READ, clock)
                c.query(
                    "SELECT seq, body FROM messages WHERE mailbox_id = ? AND seq > ? ORDER BY seq LIMIT ?",
                    id, after, limit + 1,
                ) { MessageBody(it.getLong(1), Keys.encode(it.getBytes(2))) }
            }
            call.respond(MessageList(rows.take(limit), more = rows.size > limit))
        }

        // A device says it has everything up to [upTo]. Messages every device has are deleted.
        post("/ack") {
            val key = deps.authenticate(call)
            val id = mailboxId(call)
            val req = call.receive<AckRequest>()
            val reader = readerId(req.reader)
            db.tx { c ->
                c.authorize(id, key, CAN_READ, clock)
                val updated = c.update(
                    """
                    UPDATE mailbox_readers r
                    SET acked_seq = GREATEST(r.acked_seq, LEAST(?, m.next_seq - 1))
                    FROM mailboxes m
                    WHERE m.id = r.mailbox_id AND r.mailbox_id = ? AND r.reader_id = ?
                    """.trimIndent(),
                    req.upTo, id, reader,
                )
                if (updated == 0) notFound("reader not registered on this mailbox")
                c.pruneAcknowledged(id)
            }
            call.respond(HttpStatusCode.NoContent)
        }
    }
}

private fun mailboxId(call: ApplicationCall): ByteArray =
    Keys.decode(call.parameters["mailbox"], 32) ?: notFound("no such mailbox")

private fun readerId(text: String?): ByteArray =
    Keys.decode(text, 16) ?: badRequest("reader id must be 16 bytes, base64url")

private fun Connection.roleOf(mailbox: ByteArray, key: ByteArray): Role? =
    queryOne("SELECT role FROM mailbox_grants WHERE mailbox_id = ? AND key_hash = ?", mailbox, key) { rs ->
        Role.entries.first { it.db == rs.getString(1) }
    }

/**
 * 401 if the key is unknown (including a key forgotten after its mailbox was deleted),
 * 403 if it is a backup key or has no suitable grant on this mailbox (a vendor's key on the group mailbox),
 * 404 if the mailbox does not exist.
 */
private fun Connection.authorize(mailbox: ByteArray, key: ByteArray, allowed: Set<Role>, clock: Clock): Role {
    requireKey(key, KeyKind.SYNC, clock)
    val exists = queryOne("SELECT 1 FROM mailboxes WHERE id = ?", mailbox) { true } ?: false
    if (!exists) notFound("no such mailbox")
    val role = roleOf(mailbox, key) ?: forbidden("this key may not use this mailbox")
    if (role !in allowed) forbidden("this key may not do that on this mailbox")
    val day = today(clock)
    update("UPDATE mailboxes SET last_used_on = ? WHERE id = ? AND last_used_on <> ?", day, mailbox, day)
    return role
}

private fun Connection.requireAnOwner(mailbox: ByteArray) {
    val owners = queryOne("SELECT count(*) FROM mailbox_grants WHERE mailbox_id = ? AND role = 'owner'", mailbox) {
        it.getInt(1)
    } ?: 0
    if (owners == 0) conflict("a mailbox must keep at least one owner")
}

/** Deletes messages that every registered reader has acknowledged (R11.9b). */
private fun Connection.pruneAcknowledged(mailbox: ByteArray) {
    update(
        """
        DELETE FROM messages
        WHERE mailbox_id = ?
          AND seq <= (SELECT min(acked_seq) FROM mailbox_readers WHERE mailbox_id = ?)
        """.trimIndent(),
        mailbox, mailbox,
    )
}
