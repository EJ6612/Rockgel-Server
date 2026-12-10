// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

/** Settings, all from environment variables so Docker Compose can set them. */
data class Config(
    val databaseUrl: String,
    val databaseUser: String,
    val databasePassword: String,
    val host: String,
    val port: Int,
    /** Database connections. 10 suits a 2 GB server; the 1 GB settings use 4. */
    val databasePoolSize: Int,
    /** Backups uploaded or downloaded at the same time; more wait their turn. Each can use ~100 MB briefly. */
    val maxBackupTransfers: Int,
) {
    companion object {
        fun fromEnvironment(env: Map<String, String> = System.getenv()): Config = Config(
            databaseUrl = env["ROCKGEL_DATABASE_URL"] ?: "jdbc:postgresql://localhost:5432/rockgel",
            databaseUser = env["ROCKGEL_DATABASE_USER"] ?: "rockgel",
            databasePassword = env["ROCKGEL_DATABASE_PASSWORD"] ?: "",
            host = env["ROCKGEL_HOST"] ?: "0.0.0.0",
            port = env["ROCKGEL_PORT"]?.toIntOrNull() ?: 8080,
            databasePoolSize = env["ROCKGEL_DB_POOL_SIZE"]?.toIntOrNull()?.coerceIn(2, 50) ?: 10,
            maxBackupTransfers = env["ROCKGEL_MAX_BACKUP_TRANSFERS"]?.toIntOrNull()?.coerceIn(1, 32) ?: 4,
        )
    }
}
