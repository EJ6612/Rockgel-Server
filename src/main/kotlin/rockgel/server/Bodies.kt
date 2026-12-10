// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.contentLength
import io.ktor.server.request.receiveChannel
import io.ktor.utils.io.readAvailable
import java.io.ByteArrayOutputStream

/**
 * Reads the request body, refusing with 413 as soon as it passes [max] bytes. When the client says how big
 * the body is (the apps always do), it is read into an array of exactly that size, so a 32 MiB backup takes
 * 32 MiB of memory rather than the up to 64 MiB a growing buffer would.
 */
suspend fun ApplicationCall.receiveBytesLimited(max: Long): ByteArray {
    val declared = request.contentLength()
    if (declared != null && declared > max) tooLarge(max)
    val channel = receiveChannel()
    if (declared != null) {
        val out = ByteArray(declared.toInt())
        var read = 0
        while (read < out.size) {
            val n = channel.readAvailable(out, read, out.size - read)
            if (n == -1) badRequest("body shorter than Content-Length")
            read += n
        }
        return out
    }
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
