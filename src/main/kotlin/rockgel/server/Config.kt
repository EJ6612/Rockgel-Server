// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

/** Settings, all from environment variables so Docker Compose can set them. */
data class Config(
    val databaseUrl: String,
    val databaseUser: String,
    val databasePassword: String,
    val host: String,
    val port: Int,
) {
    companion object {
        fun fromEnvironment(env: Map<String, String> = System.getenv()): Config = Config(
            databaseUrl = env["ROCKGEL_DATABASE_URL"] ?: "jdbc:postgresql://localhost:5432/rockgel",
            databaseUser = env["ROCKGEL_DATABASE_USER"] ?: "rockgel",
            databasePassword = env["ROCKGEL_DATABASE_PASSWORD"] ?: "",
            host = env["ROCKGEL_HOST"] ?: "0.0.0.0",
            port = env["ROCKGEL_PORT"]?.toIntOrNull() ?: 8080,
        )
    }
}
