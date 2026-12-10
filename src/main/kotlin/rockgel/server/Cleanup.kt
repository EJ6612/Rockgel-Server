// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import rockgel.server.db.Db
import rockgel.server.db.update
import java.time.Instant
import java.time.ZoneOffset

data class CleanupReport(
    val invites: Int,
    val messages: Int,
    val mailboxes: Int,
    val keys: Int,
) {
    override fun toString() =
        "removed $invites invites, $messages messages, $mailboxes mailboxes, $keys access keys (with their backups)"
}

/**
 * Deletes data past its limit (R11.9). Runs every hour inside the server, and on demand with
 * `rockgel-server cleanup [--now=<ISO instant>]` so testers can move the clock forward (T-R11b step 9).
 */
class Cleanup(private val db: Db) {
    fun run(now: Instant): CleanupReport = db.txBlocking { c ->
        val idleCutoff = now.atZone(ZoneOffset.UTC).minusMonths(Limits.IDLE_MONTHS).toLocalDate()

        // R11.9c: invites live 72 hours at most (used, declined and cancelled ones are deleted at once).
        val invites = c.update("DELETE FROM invites WHERE expires_at <= ?", now)
        // R11.9b: messages live 30 days at most (acknowledged ones are deleted at once).
        val messages = c.update("DELETE FROM messages WHERE created_at < ?", now.minus(Limits.MESSAGE_TTL))
        // R11.9d: mailboxes not used for 12 months.
        val mailboxes = c.update("DELETE FROM mailboxes WHERE last_used_on < ?", idleCutoff)
        // R11.9d: keys not used for 12 months, which takes their backups with them.
        var keys = c.update("DELETE FROM access_keys WHERE last_used_on < ?", idleCutoff)
        keys += c.forgetOrphanSyncKeys()

        CleanupReport(invites, messages, mailboxes, keys)
    }
}
