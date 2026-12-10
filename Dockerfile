# SPDX-License-Identifier: AGPL-3.0-or-later
# Builds the Rockgel server. Used by docker-compose.yml; tests run separately (see README).
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle ./gradle
# Gradle and the Kotlin compiler kept to one modest JVM, so the build also works on a 1 GB server with swap.
ENV GRADLE_OPTS="-Dorg.gradle.jvmargs=-Xmx384m -Dkotlin.compiler.execution.strategy=in-process"
RUN ./gradlew --no-daemon -q -Pkotlin.compiler.execution.strategy=in-process dependencies > /dev/null
COPY src ./src
RUN ./gradlew --no-daemon -q -Pkotlin.compiler.execution.strategy=in-process installDist

FROM eclipse-temurin:21-jre
RUN useradd --system --no-create-home rockgel
COPY --from=build /src/build/install/rockgel-server /opt/rockgel-server
USER rockgel
EXPOSE 8080
# Overridden by docker-compose.yml (2 GB) or deploy/compose.1gb.yml (1 GB).
ENV JAVA_OPTS="-XX:MaxRAMPercentage=60"
ENTRYPOINT ["/opt/rockgel-server/bin/rockgel-server"]
CMD ["serve"]
