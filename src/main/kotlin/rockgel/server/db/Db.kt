// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server.db

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.sql.Connection
import java.sql.PreparedStatement
import java.sql.ResultSet
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import javax.sql.DataSource

/** A thin layer over JDBC: transactions and migrations, nothing clever. */
class Db(val dataSource: DataSource) : AutoCloseable {

    /** Runs [block] in one transaction on an IO thread. */
    suspend fun <T> tx(block: (Connection) -> T): T = withContext(Dispatchers.IO) { txBlocking(block) }

    fun <T> txBlocking(block: (Connection) -> T): T = dataSource.connection.use { c ->
        c.autoCommit = false
        try {
            val result = block(c)
            c.commit()
            result
        } catch (e: Throwable) {
            c.rollback()
            throw e
        }
    }

    /** Applies the numbered scripts in resources/db that have not run yet. */
    fun migrate() = txBlocking { c ->
        c.createStatement().use { s ->
            s.execute("SELECT pg_advisory_xact_lock(7426345)") // one migrator at a time
            s.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)")
        }
        val applied = c.query("SELECT version FROM schema_version") { it.getInt(1) }.toSet()
        for ((version, name) in MIGRATIONS) {
            if (version in applied) continue
            val sql = Db::class.java.getResource("/db/$name")?.readText()
                ?: error("Missing migration $name")
            c.createStatement().use { it.execute(sql) }
            c.update("INSERT INTO schema_version (version) VALUES (?)", version)
        }
    }

    override fun close() {
        (dataSource as? AutoCloseable)?.close()
    }

    companion object {
        private val MIGRATIONS = listOf(1 to "V1__init.sql", 2 to "V2__writer_role.sql")

        fun connect(url: String, user: String, password: String, poolSize: Int = 10): Db {
            val cfg = HikariConfig().apply {
                jdbcUrl = url
                username = user
                this.password = password
                maximumPoolSize = poolSize
                poolName = "rockgel"
            }
            return Db(HikariDataSource(cfg))
        }
    }
}

// Small helpers so the SQL in the routes stays readable.

fun PreparedStatement.bind(vararg params: Any?): PreparedStatement {
    params.forEachIndexed { i, p ->
        val idx = i + 1
        when (p) {
            null -> setObject(idx, null)
            is ByteArray -> setBytes(idx, p)
            is Instant -> setTimestamp(idx, Timestamp.from(p))
            is LocalDate -> setObject(idx, p)
            is java.util.UUID -> setObject(idx, p)
            is Int -> setInt(idx, p)
            is Long -> setLong(idx, p)
            is String -> setString(idx, p)
            else -> setObject(idx, p)
        }
    }
    return this
}

fun Connection.update(sql: String, vararg params: Any?): Int =
    prepareStatement(sql).use { it.bind(*params).executeUpdate() }

fun <T> Connection.query(sql: String, vararg params: Any?, map: (ResultSet) -> T): List<T> =
    prepareStatement(sql).use { ps ->
        ps.bind(*params).executeQuery().use { rs ->
            val out = ArrayList<T>()
            while (rs.next()) out += map(rs)
            out
        }
    }

fun <T> Connection.queryOne(sql: String, vararg params: Any?, map: (ResultSet) -> T): T? =
    query(sql, *params, map = map).firstOrNull()
