// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.http.HttpStatusCode
import kotlinx.serialization.Serializable

/** Thrown anywhere in a request to answer with [status] and a short, content-free message. */
class ApiException(val status: HttpStatusCode, override val message: String) : RuntimeException(message, null, false, false)

@Serializable
data class ErrorBody(val error: String)

object Status {
    /** RFC 9110 renamed 413 "Content Too Large"; Table 4.7 uses that name. */
    val ContentTooLarge = HttpStatusCode(413, "Content Too Large")
}

fun unauthorized(): Nothing = throw ApiException(HttpStatusCode.Unauthorized, "missing or unknown access key")
fun forbidden(msg: String = "this key may not do that"): Nothing = throw ApiException(HttpStatusCode.Forbidden, msg)
fun notFound(msg: String = "not found"): Nothing = throw ApiException(HttpStatusCode.NotFound, msg)
fun gone(msg: String = "this invite has been used, cancelled or has expired"): Nothing = throw ApiException(HttpStatusCode.Gone, msg)
fun conflict(msg: String): Nothing = throw ApiException(HttpStatusCode.Conflict, msg)
fun badRequest(msg: String): Nothing = throw ApiException(HttpStatusCode.BadRequest, msg)
fun tooLarge(max: Long): Nothing = throw ApiException(Status.ContentTooLarge, "body larger than $max bytes")
