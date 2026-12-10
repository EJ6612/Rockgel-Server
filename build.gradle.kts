// SPDX-License-Identifier: AGPL-3.0-or-later
plugins {
    kotlin("jvm") version "2.5.0"
    kotlin("plugin.serialization") version "2.5.0"
    application
}

group = "rockgel"
version = "0.1.0"

repositories {
    mavenCentral()
}

val ktorVersion = "3.6.2"

dependencies {
    // Every dependency is free software and none of them phones home (R11.8e, R12.3).
    implementation("io.ktor:ktor-server-core:$ktorVersion")          // Apache-2.0
    implementation("io.ktor:ktor-server-netty:$ktorVersion")         // Apache-2.0
    implementation("io.ktor:ktor-server-content-negotiation:$ktorVersion")
    implementation("io.ktor:ktor-server-status-pages:$ktorVersion")
    implementation("io.ktor:ktor-serialization-kotlinx-json:$ktorVersion")
    implementation("org.postgresql:postgresql:42.7.15")              // BSD-2-Clause
    implementation("com.zaxxer:HikariCP:7.1.0")                      // Apache-2.0
    implementation("org.slf4j:slf4j-simple:2.0.17")                  // MIT

    testImplementation(kotlin("test"))
    testImplementation("io.ktor:ktor-server-test-host:$ktorVersion")
}

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("rockgel.server.MainKt")
    applicationName = "rockgel-server"
}

tasks.test {
    useJUnitPlatform()
    // Tests need a throwaway PostgreSQL database; see README "Running the tests".
    environment("ROCKGEL_TEST_DATABASE_URL", System.getenv("ROCKGEL_TEST_DATABASE_URL") ?: "")
}
