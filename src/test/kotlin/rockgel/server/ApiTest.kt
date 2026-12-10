// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

import io.ktor.client.HttpClient
import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.client.statement.readRawBytes
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import rockgel.server.db.query
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

private fun json(text: String) = Json.parseToJsonElement(text).jsonObject

private suspend fun HttpClient.upload(key: String, bytes: ByteArray): HttpResponse = post("/v1/backups") {
    bearer(key)
    header("Rockgel-Backup-Format", "1")
    contentType(ContentType.Application.OctetStream)
    setBody(bytes)
}

private suspend fun HttpClient.send(key: String, mailbox: String, bytes: ByteArray) = post("/v1/mailboxes/$mailbox/messages") {
    bearer(key); contentType(ContentType.Application.OctetStream); setBody(bytes)
}

private suspend fun HttpClient.grant(owner: String, mailbox: String, key: String, role: String) =
    put("/v1/mailboxes/$mailbox/grants/${hashOf(key)}") {
        bearer(owner); contentType(ContentType.Application.Json); setBody("""{"role":"$role"}""")
    }

/** One test per row of SRS Table 4.7 (except plain HTTP, which Caddy refuses; see deploy/Caddyfile). */
class Table47Test {

    @Test fun `list backups with no access key gives 401`() = rockgelTest { client, _ ->
        assertEquals(HttpStatusCode.Unauthorized, client.get("/v1/backups").status)
    }

    @Test fun `list backups with a wrong access key gives 401`() = rockgelTest { client, _ ->
        assertEquals(HttpStatusCode.Created, client.upload(newKey(), byteArrayOf(1)).status)
        assertEquals(HttpStatusCode.Unauthorized, client.get("/v1/backups") { bearer(newKey()) }.status)
    }

    @Test fun `upload a 33 MiB file gives 413`() = rockgelTest { client, _ ->
        val response = client.upload(newKey(), ByteArray(33 * 1024 * 1024))
        assertEquals(413, response.status.value)
    }

    @Test fun `61 requests within one minute with one key gives 429 from the 61st`() =
        rockgelTest(requestsPerMinute = Limits.REQUESTS_PER_MINUTE) { client, clock ->
            assertEquals(60, Limits.REQUESTS_PER_MINUTE)
            val key = newKey()
            client.upload(key, byteArrayOf(1)) // request 1
            repeat(59) { assertEquals(HttpStatusCode.OK, client.get("/v1/backups") { bearer(key) }.status) }
            assertEquals(HttpStatusCode.TooManyRequests, client.get("/v1/backups") { bearer(key) }.status)
            // Another key is not affected, and the next minute starts afresh.
            assertEquals(HttpStatusCode.Created, client.upload(newKey(), byteArrayOf(1)).status)
            clock.advance(Duration.ofMinutes(1))
            assertEquals(HttpStatusCode.OK, client.get("/v1/backups") { bearer(key) }.status)
        }

    @Test fun `after 6 uploads the list holds exactly the 5 newest`() = rockgelTest { client, clock ->
        val key = newKey()
        val ids = (1..6).map { n ->
            clock.advance(Duration.ofDays(1))
            json(client.upload(key, byteArrayOf(n.toByte())).bodyAsText())["id"]!!.jsonPrimitive.content
        }
        val listed = json(client.get("/v1/backups") { bearer(key) }.bodyAsText())["backups"]!!.jsonArray
            .map { it.jsonObject["id"]!!.jsonPrimitive.content }
        assertEquals(ids.drop(1).reversed(), listed)
    }

    @Test fun `download a backup then delete all`() = rockgelTest { client, _ ->
        val key = newKey()
        val data = randomBytes(1000)
        val id = json(client.upload(key, data).bodyAsText())["id"]!!.jsonPrimitive.content
        val download = client.get("/v1/backups/$id") { bearer(key) }
        assertEquals(HttpStatusCode.OK, download.status)
        assertContentEquals(data, download.readRawBytes())
        assertEquals("1", download.headers["Rockgel-Backup-Format"])
        assertEquals(HttpStatusCode.NoContent, client.delete("/v1/backups") { bearer(key) }.status)
        val list = json(client.get("/v1/backups") { bearer(key) }.bodyAsText())
        assertEquals(0, list["backups"]!!.jsonArray.size)
        assertEquals(0, TestDb.db.txBlocking { c -> c.query("SELECT 1 FROM backups") { 1 } }.size)
    }

    @Test fun `fetch a mailbox with the right key gives encrypted messages only`() = rockgelTest { client, _ ->
        val group = newKey(); val mailbox = newId()
        assertEquals(HttpStatusCode.Created, client.put("/v1/mailboxes/$mailbox") { bearer(group) }.status)
        val payload = randomBytes(200)
        assertEquals(HttpStatusCode.Created, client.send(group, mailbox, payload).status)
        val response = client.get("/v1/mailboxes/$mailbox/messages") { bearer(group) }
        assertEquals(HttpStatusCode.OK, response.status)
        val messages = json(response.bodyAsText())["messages"]!!.jsonArray
        assertEquals(1, messages.size)
        val m = messages[0].jsonObject
        assertEquals(setOf("seq", "body"), m.keys) // no sender, no time, nothing else
        assertContentEquals(payload, java.util.Base64.getUrlDecoder().decode(m["body"]!!.jsonPrimitive.content))
    }

    @Test fun `fetch a mailbox with the old key after a member is removed gives 401`() = rockgelTest { client, _ ->
        // One key per phone (docs/sync-protocol.md): a partner owns the mailboxes, the coordinator writes,
        // a viewer reads, and the vendor reads their own vendor mailbox.
        val partner = newKey(); val coordinator = newKey(); val viewer = newKey(); val vendor = newKey()
        val groupMailbox = newId(); val vendorMailbox = newId()
        client.put("/v1/mailboxes/$groupMailbox") { bearer(partner) }
        client.grant(partner, groupMailbox, coordinator, "writer")
        client.grant(partner, groupMailbox, viewer, "reader")
        client.put("/v1/mailboxes/$vendorMailbox") { bearer(partner) }
        client.grant(partner, vendorMailbox, coordinator, "owner")
        client.grant(partner, vendorMailbox, vendor, "reader")
        assertEquals(HttpStatusCode.OK, client.get("/v1/mailboxes/$groupMailbox/messages") { bearer(viewer) }.status)

        // The partner removes the viewer: new group secret and mailbox for the phones that stay,
        // then the old mailbox is deleted (R11.6f, docs/sync-protocol.md "Removing a member").
        val newMailbox = newId()
        client.put("/v1/mailboxes/$newMailbox") { bearer(partner) }
        assertEquals(HttpStatusCode.NoContent, client.grant(partner, newMailbox, coordinator, "writer").status)
        assertEquals(HttpStatusCode.NoContent, client.delete("/v1/mailboxes/$groupMailbox") { bearer(partner) }.status)

        assertEquals(HttpStatusCode.Unauthorized, client.get("/v1/mailboxes/$groupMailbox/messages") { bearer(viewer) }.status)
        assertEquals(HttpStatusCode.Unauthorized, client.get("/v1/mailboxes/$newMailbox/messages") { bearer(viewer) }.status)
        // Everyone else keeps their own key.
        assertEquals(HttpStatusCode.OK, client.get("/v1/mailboxes/$newMailbox/messages") { bearer(coordinator) }.status)
        assertEquals(HttpStatusCode.OK, client.get("/v1/mailboxes/$vendorMailbox/messages") { bearer(vendor) }.status)
    }

    @Test fun `removing a vendor ends their key`() = rockgelTest { client, _ ->
        val partner = newKey(); val vendor = newKey(); val vendorMailbox = newId()
        client.put("/v1/mailboxes/$vendorMailbox") { bearer(partner) }
        client.grant(partner, vendorMailbox, vendor, "reader")
        client.delete("/v1/mailboxes/$vendorMailbox") { bearer(partner) }
        assertEquals(HttpStatusCode.Unauthorized, client.get("/v1/mailboxes/$vendorMailbox/messages") { bearer(vendor) }.status)
    }

    @Test fun `request an invite that was already used or is over 72 hours old gives 410`() = rockgelTest { client, clock ->
        val group = newKey()
        client.put("/v1/mailboxes/${newId()}") { bearer(group) }
        val used = newId(); val old = newId()
        for (t in listOf(used, old)) {
            assertEquals(HttpStatusCode.Created, client.post("/v1/invites") {
                bearer(group); contentType(ContentType.Application.Json); setBody("""{"token":"$t"}""")
            }.status)
        }
        val req: suspend (String) -> HttpStatusCode = { t ->
            client.post("/v1/invites/$t/request") { contentType(ContentType.Application.OctetStream); setBody(randomBytes(64)) }.status
        }
        assertEquals(HttpStatusCode.Accepted, req(used))
        assertEquals(HttpStatusCode.Gone, req(used))
        clock.advance(Duration.ofHours(72).plusSeconds(1))
        assertEquals(HttpStatusCode.Gone, req(old))
        assertEquals(HttpStatusCode.Gone, req(newId())) // never existed: same answer
    }

    @Test fun `fetch the group mailbox with a vendor's key gives 403`() = rockgelTest { client, _ ->
        val group = newKey(); val groupMailbox = newId()   // `group` is a partner's phone key
        val vendor = newKey(); val vendorMailbox = newId()
        client.put("/v1/mailboxes/$groupMailbox") { bearer(group) }
        client.put("/v1/mailboxes/$vendorMailbox") { bearer(group) }
        client.grant(group, vendorMailbox, vendor, "reader")
        assertEquals(HttpStatusCode.Forbidden, client.get("/v1/mailboxes/$groupMailbox/messages") { bearer(vendor) }.status)
        // And a vendor can read, but not write, their own mailbox.
        assertEquals(HttpStatusCode.OK, client.get("/v1/mailboxes/$vendorMailbox/messages") { bearer(vendor) }.status)
        assertEquals(HttpStatusCode.Forbidden, client.send(vendor, vendorMailbox, byteArrayOf(1)).status)
    }
}

class FlowTest {

    @Test fun `invite flow - request, approve, answer once`() = rockgelTest { client, _ ->
        val group = newKey()
        client.put("/v1/mailboxes/${newId()}") { bearer(group) }
        val token = newId()
        client.post("/v1/invites") { bearer(group); contentType(ContentType.Application.Json); setBody("""{"token":"$token"}""") }

        assertEquals(HttpStatusCode.Accepted, client.get("/v1/invites/$token/response").status)
        assertEquals(HttpStatusCode.Conflict, client.post("/v1/invites/$token/approve") { bearer(group); setBody(byteArrayOf(1)) }.status)

        val joinRequest = randomBytes(100)
        client.post("/v1/invites/$token/request") { setBody(joinRequest) }
        val status = json(client.get("/v1/invites/$token") { bearer(group) }.bodyAsText())
        assertEquals("requested", status["state"]!!.jsonPrimitive.content)
        assertContentEquals(joinRequest, java.util.Base64.getUrlDecoder().decode(status["joinRequest"]!!.jsonPrimitive.content))

        // Someone else's key can't approve.
        val stranger = newKey()
        client.put("/v1/mailboxes/${newId()}") { bearer(stranger) }
        assertEquals(HttpStatusCode.Forbidden, client.post("/v1/invites/$token/approve") { bearer(stranger); setBody(byteArrayOf(1)) }.status)

        val welcome = randomBytes(300)
        assertEquals(HttpStatusCode.NoContent, client.post("/v1/invites/$token/approve") { bearer(group); setBody(welcome) }.status)
        val answer = client.get("/v1/invites/$token/response")
        assertEquals(HttpStatusCode.OK, answer.status)
        assertContentEquals(welcome, answer.readRawBytes())
        assertEquals(HttpStatusCode.Gone, client.get("/v1/invites/$token/response").status)
    }

    @Test fun `declined and cancelled invites end`() = rockgelTest { client, _ ->
        val group = newKey()
        client.put("/v1/mailboxes/${newId()}") { bearer(group) }
        val a = newId(); val b = newId()
        for (t in listOf(a, b)) client.post("/v1/invites") { bearer(group); contentType(ContentType.Application.Json); setBody("""{"token":"$t"}""") }
        client.post("/v1/invites/$a/request") { setBody(byteArrayOf(1)) }
        assertEquals(HttpStatusCode.NoContent, client.post("/v1/invites/$a/decline") { bearer(group) }.status)
        assertEquals(HttpStatusCode.Gone, client.get("/v1/invites/$a/response").status)
        assertEquals(HttpStatusCode.Gone, client.post("/v1/invites/$a/request") { setBody(byteArrayOf(1)) }.status)
        assertEquals(HttpStatusCode.NoContent, client.delete("/v1/invites/$b") { bearer(group) }.status)
        assertEquals(HttpStatusCode.Gone, client.post("/v1/invites/$b/request") { setBody(byteArrayOf(1)) }.status)
    }

    @Test fun `messages are deleted once every reader has acknowledged them`() = rockgelTest { client, _ ->
        val group = newKey(); val mailbox = newId()
        client.put("/v1/mailboxes/$mailbox") { bearer(group) }
        val phoneA = newReader(); val phoneB = newReader()
        for (r in listOf(phoneA, phoneB)) client.put("/v1/mailboxes/$mailbox/readers/$r") { bearer(group) }
        repeat(3) { client.send(group, mailbox, byteArrayOf(it.toByte())) }

        suspend fun ack(reader: String, upTo: Long) = client.post("/v1/mailboxes/$mailbox/ack") {
            bearer(group); contentType(ContentType.Application.Json); setBody("""{"reader":"$reader","upTo":$upTo}""")
        }
        suspend fun count() = json(client.get("/v1/mailboxes/$mailbox/messages") { bearer(group) }.bodyAsText())["messages"]!!.jsonArray.size

        assertEquals(HttpStatusCode.NoContent, ack(phoneA, 3).status)
        assertEquals(3, count())
        ack(phoneB, 2)
        assertEquals(1, count())
        ack(phoneB, 99) // clamped to what exists
        assertEquals(0, count())
        // A later message gets the next number.
        val seq = json(client.send(group, mailbox, byteArrayOf(9)).bodyAsText())["seq"]!!.jsonPrimitive.long
        assertEquals(4, seq)
    }

    @Test fun `a writer can send and read but not manage the mailbox`() = rockgelTest { client, _ ->
        val partner = newKey(); val coordinator = newKey(); val mailbox = newId()
        client.put("/v1/mailboxes/$mailbox") { bearer(partner) }
        client.grant(partner, mailbox, coordinator, "writer")
        assertEquals(HttpStatusCode.Created, client.send(coordinator, mailbox, byteArrayOf(1)).status)
        assertEquals(HttpStatusCode.OK, client.get("/v1/mailboxes/$mailbox/messages") { bearer(coordinator) }.status)
        assertEquals(HttpStatusCode.OK, client.put("/v1/mailboxes/$mailbox/readers/${newReader()}") { bearer(coordinator) }.status)
        assertEquals(HttpStatusCode.Forbidden, client.delete("/v1/mailboxes/$mailbox/grants/${hashOf(partner)}") { bearer(coordinator) }.status)
        assertEquals(HttpStatusCode.Forbidden, client.grant(coordinator, mailbox, newKey(), "owner").status)
        assertEquals(HttpStatusCode.Forbidden, client.delete("/v1/mailboxes/$mailbox") { bearer(coordinator) }.status)
    }

    @Test fun `backup and sync keys can't be mixed`() = rockgelTest { client, _ ->
        val key = newKey()
        client.upload(key, byteArrayOf(1))
        assertEquals(HttpStatusCode.Forbidden, client.put("/v1/mailboxes/${newId()}") { bearer(key) }.status)
        val sync = newKey()
        client.put("/v1/mailboxes/${newId()}") { bearer(sync) }
        assertEquals(HttpStatusCode.Forbidden, client.get("/v1/backups") { bearer(sync) }.status)
    }

    @Test fun `info reports a compatible API`() = rockgelTest { client, _ ->
        val info = json(client.get("/v1/info").bodyAsText())
        assertEquals("rockgel-server", info["service"]!!.jsonPrimitive.content)
        assertEquals(Limits.API_VERSION, info["apiVersion"]!!.jsonPrimitive.int)
    }
}

class CleanupTest {

    @Test fun `clean-up removes data past its limits`() = rockgelTest { client, clock ->
        val backupKey = newKey()
        client.upload(backupKey, byteArrayOf(1))
        val group = newKey(); val mailbox = newId()
        client.put("/v1/mailboxes/$mailbox") { bearer(group) }
        client.send(group, mailbox, byteArrayOf(1))
        client.post("/v1/invites") { bearer(group); contentType(ContentType.Application.Json); setBody("""{"token":"${newId()}"}""") }

        val cleanup = Cleanup(TestDb.db)
        fun count(table: String) = TestDb.db.txBlocking { c -> c.query("SELECT count(*) FROM $table") { it.getInt(1) } }.single()

        assertEquals(CleanupReport(0, 0, 0, 0), cleanup.run(clock.now.plus(Duration.ofHours(71))))
        cleanup.run(clock.now.plus(Duration.ofHours(73)))
        assertEquals(0, count("invites"))
        assertEquals(1, count("messages"))

        cleanup.run(clock.now.plus(Duration.ofDays(31)))
        assertEquals(0, count("messages"))
        assertEquals(1, count("backups"))
        assertEquals(1, count("mailboxes"))

        cleanup.run(clock.now.plus(Duration.ofDays(13 * 31)))
        assertEquals(0, count("backups"))
        assertEquals(0, count("mailboxes"))
        assertEquals(0, count("access_keys"))
    }

    @Test fun `nothing readable is stored`() = rockgelTest { client, _ ->
        // The server never receives plain text from a correct app, but check it stores nothing extra
        // about the request either: every column is a hash, an opaque id, a size, a date or the blob.
        val key = newKey()
        client.upload(key, "Ceremony with Sam".toByteArray()) // pretend an app forgot to encrypt
        val columns = TestDb.db.txBlocking { c ->
            c.query(
                "SELECT table_name || '.' || column_name FROM information_schema.columns WHERE table_schema = 'public' ORDER BY 1",
            ) { it.getString(1) }
        }
        assertTrue(columns.none { it.contains("ip") || it.contains("name") || it.contains("email") }, columns.toString())
    }
}
