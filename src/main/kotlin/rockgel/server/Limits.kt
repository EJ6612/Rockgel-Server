// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import java.time.Duration

/** The numbers the SRS fixes (R11.8d, R11.9), in one place. */
object Limits {
    const val API_VERSION = 1

    const val MAX_BACKUP_BYTES: Long = 32L * 1024 * 1024        // R11.8d: refuse backups over 32 MiB
    const val MAX_MESSAGE_BYTES: Long = 4L * 1024 * 1024         // one sync message (not fixed by the SRS)
    const val MAX_INVITE_BLOB_BYTES: Long = 64L * 1024           // an encrypted join request or approval
    const val BACKUPS_KEPT = 5                                   // R11.9a
    const val REQUESTS_PER_MINUTE = 60                           // R11.8d, per access key (one per phone)
    const val MAX_MESSAGES_PER_FETCH = 100

    val INVITE_TTL: Duration = Duration.ofHours(72)              // R11.2b, R11.9c
    val MESSAGE_TTL: Duration = Duration.ofDays(30)              // R11.9b
    const val IDLE_MONTHS = 12L                                  // R11.9d
}
