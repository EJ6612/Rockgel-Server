// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server.routes

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.serialization.Serializable
import rockgel.server.Deps
import rockgel.server.KeyKind
import rockgel.server.Keys
import rockgel.server.Limits
import rockgel.server.badRequest
import rockgel.server.conflict
import rockgel.server.db.queryOne
import rockgel.server.db.update
import rockgel.server.forbidden
import rockgel.server.gone
import rockgel.server.receiveBytesLimited
import rockgel.server.requireKey
import java.sql.Connection
import java.time.Instant

@Serializable data class CreateInvite(val token: String)
@Serializable data class InviteCreated(val expiresAt: String)
@Serializable data class InviteStatus(val state: String, val expiresAt: String, val joinRequest: String? = null)
@Serializable data class PendingBody(val state: String)

private class InviteRow(val creator: ByteArray, val state: String, val expiresAt: Instant, val joinRequest: ByteArray?, val approval: ByteArray?)

/**
 * Invites (R11.2, R11.8a): create, request, approve.
 *
 * The invite link carries a one-time secret S that the server never sees (R11.6d). Both phones derive
 * an invite token T from S; the server stores only SHA-256(T). The joining phone has no access key
 * yet, so for its two calls T itself is the credential. The join request and the approval are
 * encrypted with keys from S, and nothing is shared until the inviter approves (R11.2d, R11.6g).
 *
 * An unknown, used, declined, cancelled or expired token all answer 410 Gone, so the server says
 * nothing about which invites ever existed.
 */
fun Route.inviteRoutes(deps: Deps) {
    val db = deps.db
    val clock = deps.clock

    // Inviter: open an invite for 72 hours.
    post("/v1/invites") {
        val key = deps.authenticate(call)
        val token = Keys.decode(call.receive<CreateInvite>().token, 32) ?: badRequest("token must be 32 bytes, base64url")
        val expires = clock.instant().plus(Limits.INVITE_TTL)
        db.tx { c ->
            c.requireKey(key, KeyKind.SYNC, clock)
            val inserted = c.update(
                """
                INSERT INTO invites (token_hash, creator_key_hash, state, expires_at) VALUES (?, ?, 'open', ?)
                ON CONFLICT (token_hash) DO NOTHING
                """.trimIndent(),
                Keys.sha256(token), key, expires,
            )
            if (inserted == 0) conflict("invite already exists")
        }
        call.respond(HttpStatusCode.Created, InviteCreated(expires.toString()))
    }

    // Joiner: send the encrypted join request. Works once.
    post("/v1/invites/{token}/request") {
        val tokenHash = joinerToken(deps, call)
        val body = call.receiveBytesLimited(Limits.MAX_INVITE_BLOB_BYTES)
        if (body.isEmpty()) badRequest("empty join request")
        db.tx { c ->
            val inv = c.liveInvite(tokenHash, clock.instant()) ?: gone()
            if (inv.state != "open") gone()
            c.update("UPDATE invites SET state = 'requested', join_request = ? WHERE token_hash = ?", body, tokenHash)
        }
        call.respond(HttpStatusCode.Accepted, PendingBody("requested"))
    }

    // Joiner: wait for the answer. 202 while waiting, 200 with the encrypted approval (once), 410 if declined.
    get("/v1/invites/{token}/response") {
        val tokenHash = joinerToken(deps, call)
        val approval = db.tx { c ->
            val inv = c.liveInvite(tokenHash, clock.instant()) ?: gone()
            if (inv.state != "approved") return@tx null to inv.state
            c.update("DELETE FROM invites WHERE token_hash = ?", tokenHash) // used: R11.9c
            inv.approval to inv.state
        }
        val bytes = approval.first
        if (bytes == null) call.respond(HttpStatusCode.Accepted, PendingBody(approval.second))
        else call.respondBytes(bytes, ContentType.Application.OctetStream)
    }

    // Inviter: see whether someone has asked to join, and read their encrypted request.
    get("/v1/invites/{token}") {
        val key = deps.authenticate(call)
        val tokenHash = inviterToken(call)
        val inv = db.tx { c -> c.inviterInvite(tokenHash, key, deps) }
        call.respond(InviteStatus(inv.state, inv.expiresAt.toString(), inv.joinRequest?.let(Keys::encode)))
    }

    // Inviter: approve, with the encrypted welcome (group secret, mailbox, server address) for the joiner.
    post("/v1/invites/{token}/approve") {
        val key = deps.authenticate(call)
        val tokenHash = inviterToken(call)
        val body = call.receiveBytesLimited(Limits.MAX_INVITE_BLOB_BYTES)
        if (body.isEmpty()) badRequest("empty approval")
        db.tx { c ->
            val inv = c.inviterInvite(tokenHash, key, deps)
            if (inv.state != "requested") conflict("nobody has asked to join with this invite yet")
            c.update("UPDATE invites SET state = 'approved', approval = ? WHERE token_hash = ?", body, tokenHash)
        }
        call.respond(HttpStatusCode.NoContent)
    }

    // Inviter: decline. A declined request ends the invite (R11.2d).
    post("/v1/invites/{token}/decline") {
        val key = deps.authenticate(call)
        val tokenHash = inviterToken(call)
        db.tx { c ->
            c.inviterInvite(tokenHash, key, deps)
            c.update("DELETE FROM invites WHERE token_hash = ?", tokenHash)
        }
        call.respond(HttpStatusCode.NoContent)
    }

    // Inviter: cancel (R11.2b).
    delete("/v1/invites/{token}") {
        val key = deps.authenticate(call)
        val tokenHash = inviterToken(call)
        db.tx { c ->
            c.inviterInvite(tokenHash, key, deps)
            c.update("DELETE FROM invites WHERE token_hash = ?", tokenHash)
        }
        call.respond(HttpStatusCode.NoContent)
    }
}

private fun joinerToken(deps: Deps, call: ApplicationCall): ByteArray {
    val text = call.parameters["token"] ?: gone()
    deps.rateLimit("invite", text)
    return Keys.decode(text, 32)?.let(Keys::sha256) ?: gone()
}

private fun inviterToken(call: ApplicationCall): ByteArray =
    Keys.decode(call.parameters["token"], 32)?.let(Keys::sha256) ?: gone()

private fun Connection.liveInvite(tokenHash: ByteArray, now: Instant): InviteRow? {
    val row = queryOne(
        "SELECT creator_key_hash, state, expires_at, join_request, approval FROM invites WHERE token_hash = ? FOR UPDATE",
        tokenHash,
    ) { rs -> InviteRow(rs.getBytes(1), rs.getString(2), rs.getTimestamp(3).toInstant(), rs.getBytes(4), rs.getBytes(5)) }
        ?: return null
    return row.takeIf { it.expiresAt.isAfter(now) }
}

private fun Connection.inviterInvite(tokenHash: ByteArray, key: ByteArray, deps: Deps): InviteRow {
    requireKey(key, KeyKind.SYNC, deps.clock)
    val inv = liveInvite(tokenHash, deps.clock.instant()) ?: gone()
    if (!inv.creator.contentEquals(key)) forbidden("only the key that made this invite can manage it")
    return inv
}
