// SPDX-License-Identifier: AGPL-3.0-or-later
package rockgel.server

object BuildInfo {
    const val VERSION = "0.1.0"

    /**
     * AGPL-3.0 section 13: users interacting with the server over a network must be offered its source.
     * If you run a modified copy for other people, point this at your modified source.
     */
    val SOURCE_URL: String = System.getenv("ROCKGEL_SOURCE_URL") ?: "https://github.com/ej6612/rockgel-server"
}
