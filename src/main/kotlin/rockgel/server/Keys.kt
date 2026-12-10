// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.http.HttpHeaders
import io.ktor.server.application.ApplicationCall
import java.security.MessageDigest
import java.util.Base64

/**
 * Access keys (R11.8b). A phone derives a 32-byte key from the recovery code (backups) or from the
 * group's or a vendor's secret (sync) and sends it as `Authorization: Bearer <base64url>`.
 * The server only ever stores SHA-256 of it. Because the key is 256 bits of derived key material,
 * a fast hash is enough; the slow, password-style hashing of the recovery code happens on the phone.
 */
object Keys {
    const val KEY_BYTES = 32
    private val decoder = Base64.getUrlDecoder()
    private val encoder = Base64.getUrlEncoder().withoutPadding()

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun decode(text: String?, expectedBytes: Int): ByteArray? {
        if (text == null || text.length > 64) return null
        if (!text.all { it.isLetterOrDigit() || it == '-' || it == '_' }) return null
        val bytes = try { decoder.decode(text) } catch (_: IllegalArgumentException) { return null }
        return bytes.takeIf { it.size == expectedBytes }
    }

    fun encode(bytes: ByteArray): String = encoder.encodeToString(bytes)

    /** The raw bearer token text, or null. Used for rate limiting before any database work. */
    fun bearerText(call: ApplicationCall): String? {
        val header = call.request.headers[HttpHeaders.Authorization] ?: return null
        if (!header.startsWith("Bearer ", ignoreCase = true)) return null
        return header.substring(7).trim()
    }

    /** SHA-256 of the presented key, or null if it is missing or malformed. */
    fun bearerHash(call: ApplicationCall): ByteArray? = decode(bearerText(call), KEY_BYTES)?.let(::sha256)

    fun requireBearerHash(call: ApplicationCall): ByteArray = bearerHash(call) ?: unauthorized()
}
