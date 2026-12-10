// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.contentLength
import io.ktor.server.request.receiveChannel
import io.ktor.utils.io.readAvailable
import java.io.ByteArrayOutputStream

/** Reads the request body, refusing with 413 as soon as it passes [max] bytes. */
suspend fun ApplicationCall.receiveBytesLimited(max: Long): ByteArray {
    request.contentLength()?.let { if (it > max) tooLarge(max) }
    val channel = receiveChannel()
    val out = ByteArrayOutputStream()
    val buf = ByteArray(64 * 1024)
    while (true) {
        val n = channel.readAvailable(buf, 0, buf.size)
        if (n == -1) break
        if (out.size().toLong() + n > max) tooLarge(max)
        out.write(buf, 0, n)
    }
    return out.toByteArray()
}
