// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.hooks.ResponseSent
import io.ktor.server.application.install
import io.ktor.server.plugins.BadRequestException
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import io.ktor.server.response.respond
import io.ktor.server.routing.routing
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import rockgel.server.routes.backupRoutes
import rockgel.server.routes.infoRoutes
import rockgel.server.routes.inviteRoutes
import rockgel.server.routes.mailboxRoutes

private val requestLog = LoggerFactory.getLogger("rockgel.requests")

/**
 * Logs method, path shape and status only: no IP addresses, no request contents, no ids or tokens
 * (R11.9e). Long base64url path segments are replaced with `*`.
 */
private val PrivacyLog = createApplicationPlugin("PrivacyLog") {
    on(ResponseSent) { call ->
        val shape = call.request.path().split('/').joinToString("/") { seg ->
            if (seg.length >= 16) "*" else seg
        }
        requestLog.info("{} {} {}", call.request.httpMethod.value, shape, call.response.status()?.value)
    }
}

fun Application.rockgel(deps: Deps) {
    install(ContentNegotiation) {
        json(Json { ignoreUnknownKeys = true; explicitNulls = false })
    }
    install(StatusPages) {
        exception<ApiException> { call, e -> call.respond(e.status, ErrorBody(e.message)) }
        exception<BadRequestException> { call, _ -> call.respond(HttpStatusCode.BadRequest, ErrorBody("malformed request")) }
        exception<Throwable> { call, e ->
            // The class name only: exception messages could quote data.
            requestLog.error("Unhandled {}", e.javaClass.name)
            call.respond(HttpStatusCode.InternalServerError, ErrorBody("internal error"))
        }
    }
    install(PrivacyLog)
    routing {
        infoRoutes()
        backupRoutes(deps)
        mailboxRoutes(deps)
        inviteRoutes(deps)
    }
}
