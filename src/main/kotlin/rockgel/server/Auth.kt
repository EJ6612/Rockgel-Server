// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import rockgel.server.db.queryOne
import rockgel.server.db.update
import java.sql.Connection
import java.time.Clock
import java.time.LocalDate
import java.time.ZoneOffset

enum class KeyKind(val db: String) { BACKUP("backup"), SYNC("sync") }

fun today(clock: Clock): LocalDate = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC)

/** The stored kind of [keyHash], or null if the server has never seen it (or has forgotten it). */
fun Connection.keyKind(keyHash: ByteArray): KeyKind? =
    queryOne("SELECT kind FROM access_keys WHERE key_hash = ?", keyHash) { rs ->
        KeyKind.entries.first { it.db == rs.getString(1) }
    }

/** Checks that [keyHash] is a known key of [kind]: unknown gives 401, the wrong kind 403. Marks it used today. */
fun Connection.requireKey(keyHash: ByteArray, kind: KeyKind, clock: Clock) {
    when (keyKind(keyHash)) {
        null -> unauthorized()
        kind -> touchKey(keyHash, clock)
        else -> forbidden("this key is for ${if (kind == KeyKind.SYNC) "cloud backup" else "sync"}")
    }
}

/** Registers [keyHash] as a key of [kind] if new. A key of the other kind gives 403. */
fun Connection.registerKey(keyHash: ByteArray, kind: KeyKind, clock: Clock) {
    update(
        "INSERT INTO access_keys (key_hash, kind, last_used_on) VALUES (?, ?, ?) ON CONFLICT (key_hash) DO NOTHING",
        keyHash, kind.db, today(clock),
    )
    requireKey(keyHash, kind, clock)
}

fun Connection.touchKey(keyHash: ByteArray, clock: Clock) {
    val day = today(clock)
    update("UPDATE access_keys SET last_used_on = ? WHERE key_hash = ? AND last_used_on <> ?", day, keyHash, day)
}

/**
 * A sync key exists only while it can open at least one mailbox. Once its last grant is gone (a
 * mailbox deleted when a member is removed, or a vendor unlinked), the key is forgotten, so any later
 * request with it gets 401 (Table 4.7: "Fetch a mailbox with the old key after a member is removed").
 */
fun Connection.forgetOrphanSyncKeys(): Int = update(
    """
    DELETE FROM access_keys k
    WHERE k.kind = 'sync'
      AND NOT EXISTS (SELECT 1 FROM mailbox_grants g WHERE g.key_hash = k.key_hash)
    """.trimIndent(),
)
