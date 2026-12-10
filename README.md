# Rockgel server

The server for Project Rockgel, a wedding planning app for Android and iPhone. It does two things, both off
until a user turns them on:

- **Online sync** (SRS R11.1–R11.6): the couple's phones and the people they share the plan with exchange
  changes through encrypted mailboxes.
- **Cloud backup** (R11.7): encrypted backups that restore on either app with just the recovery code.

It is **zero-knowledge**: it stores and passes on only data encrypted on the phones, with keys it never has.
It has no accounts and no third-party services, and anyone can run their own copy (R11.10, R11.11).

| Document | What's in it |
|---|---|
| [docs/cloud-api.md](docs/cloud-api.md) | The HTTPS API, every request and response |
| [docs/sync-protocol.md](docs/sync-protocol.md) | How the phones use it: keys, encryption, joining, removing members |
| [docs/privacy-server.md](docs/privacy-server.md) | What the server stores and for how long |

## Run your own server

You need a Linux machine with [Docker](https://docs.docker.com/engine/install/) and Docker Compose, a domain
name pointing at it, and ports 80 and 443 open. Port 80 is used only by Let's Encrypt to issue the HTTPS
certificate.

```bash
git clone https://github.com/ej6612/rockgel-server.git
cd rockgel-server
cp .env.example .env
```

Edit `.env`: set `ROCKGEL_DOMAIN` to your domain and `ROCKGEL_DB_PASSWORD` to a long random password
(`openssl rand -base64 32`). Then:

```bash
docker compose up -d
```

Check it with `curl https://<your domain>/v1/info`. In the app, choose **Use your own server** on the
Sharing or Backup & restore screen and enter `https://<your domain>`.

Updating: `git pull && docker compose up -d --build`. The database is migrated on start.

### Testing on a local network

For a demo without a domain name, set `ROCKGEL_DOMAIN` to the machine's local IP address and
`ROCKGEL_TLS=tls internal` in `.env`. Caddy then uses its own certificate authority. Install its root
certificate on the test phones (found with
`docker compose exec caddy cat /data/caddy/pki/authorities/local/root.crt`), or they will refuse the server, as
R11.11b requires.

### Running the clean-up job by hand

The server deletes expired data every hour (R11.9). To run it at once, or as if it were a later date
(T-R11b step 9):

```bash
docker compose exec server /opt/rockgel-server/bin/rockgel-server cleanup --now=2028-01-01T00:00:00Z
```

### Checking a server against SRS Table 4.7

```bash
scripts/api-check.sh https://<your domain>
```

## Development

Requires JDK 21. The server is Kotlin with [Ktor](https://ktor.io/) on PostgreSQL. Its only runtime
dependencies are Ktor, the PostgreSQL JDBC driver, HikariCP and SLF4J, with no analytics, error tracking, CDN or
push service (T-R11b step 18). List them with `./gradlew dependencies --configuration runtimeClasspath`.

| Path | What |
|---|---|
| `src/main/kotlin/rockgel/server/routes/` | The API: backups, mailboxes, invites, info |
| `src/main/kotlin/rockgel/server/Cleanup.kt` | Deleting data past its limits (R11.9) |
| `src/main/resources/db/` | Database schema |
| `src/test/kotlin/` | Tests, including each row of SRS Table 4.7 |
| `deploy/Caddyfile` | HTTPS, refusing plain HTTP, no access logs |
| `scripts/` | Test database, API check |

### Running the tests

The tests need a throwaway PostgreSQL database:

```bash
eval "$(scripts/test-db.sh)"
```

```bash
./gradlew test
```

### Running locally without Docker

```bash
ROCKGEL_DATABASE_URL=jdbc:postgresql://localhost:5432/rockgel ROCKGEL_DATABASE_USER=rockgel \
ROCKGEL_DATABASE_PASSWORD=... ./gradlew run
```

This serves plain HTTP on port 8080, for development only. Put Caddy in front for anything else.

## Licence

GNU Affero General Public License, version 3 or later (AGPL-3.0-or-later). If you run a modified copy of this
server for other people, you must offer them your modified source; set `ROCKGEL_SOURCE_URL` in `.env` to
where it is.
