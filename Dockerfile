# SPDX-License-Identifier: AGPL-3.0-or-later
# Builds the Rockgel server. Used by docker-compose.yml; tests run separately (see README).
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle ./gradle
RUN ./gradlew --no-daemon -q dependencies > /dev/null
COPY src ./src
RUN ./gradlew --no-daemon -q installDist

FROM eclipse-temurin:21-jre
RUN useradd --system --no-create-home rockgel
COPY --from=build /src/build/install/rockgel-server /opt/rockgel-server
USER rockgel
EXPOSE 8080
ENV JAVA_OPTS="-XX:MaxRAMPercentage=60"
ENTRYPOINT ["/opt/rockgel-server/bin/rockgel-server"]
CMD ["serve"]
