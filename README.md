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

### Server size

The defaults are for a server with **2 GB of RAM**. Most of it goes to PostgreSQL, whose cache keeps the API
quick; the API itself is small, because backups are streamed through it in 256 KiB pieces rather than held
whole. Measured with 8 phones each sending and then fetching 32 MiB backups at once, the API peaked at 22 MB.

| | PostgreSQL | API | Caddy | Database connections | Backups moving at once |
|---|---|---|---|---|---|
| 2 GB (default) | 1 GB | 128 MB | 128 MB | 10 | 4 |
| 1 GB | 448 MB | 96 MB | 64 MB | 4 | 2 |

A 1 GB server can hold thousands of weddings (see below). To use one, uncomment `COMPOSE_FILE` in `.env` to
load `deploy/compose.1gb.yml`, and add swap so a busy moment slows down rather than stops:

```bash
sudo fallocate -l 1G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
```

```bash
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

#### How many weddings a 1 GB server can hold

These are estimates, for a 1 GB Linode (one shared CPU core, 25 GB of disk, about 18 GB of it free for data).
They assume a typical group of 13 phones (2 partners, a Day-of Coordinator, 4 viewers and 6 vendors) and
leave out photos (SRS S8). Data unused for 12 months is deleted (R11.9d), so they count weddings that are
being planned or have just happened.

**Requests.** With the 1 GB settings limited to one CPU core, the server answered about 1,300 sync requests
a second before slowing down. A shared Linode core may be slower, so plan on about 500 a second.

| | Requests per wedding | Weddings at about 500 requests a second |
|---|---|---|
| Planning (phones sync about every 15 minutes, R11.4b) | 3–4 a minute | about 8,000 |
| Wedding day (each phone syncs about once a minute) | about 1 a second | about 500 on the same day |
| Wedding day, every phone at its 60-a-minute limit | about 13 a second | about 40 on the same day |

**Disk.** Backups take almost all of it: sync messages are deleted once fetched, or after 30 days. Each
backup key keeps its 3 newest backups (R11.9a). Assuming the partners and the coordinator use cloud backup
(9 backups per wedding), plus half again for space the database frees and reuses:

| Size of each backup | Per wedding | Weddings that fit |
|---|---|---|
| 100 KB (a large plan, as compressed text) | about 1.5 MB | about 12,000 |
| 500 KB (with long notes) | about 7 MB | about 2,500 |
| 32 MiB (the maximum, e.g. with photos) | about 450 MB | about 40 |

So without photos the CPU, at about 8,000 weddings, is the limit before the disk; with large backups, the
disk is. Backup sizes here are estimated from the data model, not measured: check the size of a real
backup to refine them. A 2 GB server has more memory for PostgreSQL's cache but the same CPU and a larger
disk (50 GB on Linode at the time of writing), so it holds about twice as many backups.

### Running the clean-up job by hand

The server deletes expired data every hour (R11.9). To run it at once, or as if it were a later date
(T-R11b step 9):

```bash
docker compose exec server /rockgel-server cleanup -now 2028-01-01T00:00:00Z
```

### Checking a server against SRS Table 4.7

```bash
scripts/api-check.sh https://<your domain>
```

## Development

Requires [Go](https://go.dev/dl/) 1.25 or later. The server uses Go's standard library for HTTP and
[pgx](https://github.com/jackc/pgx) for PostgreSQL; that is its only outside dependency, with no analytics,
error tracking, CDN or push service (T-R11b step 18). List the full set with `go list -m all`.

| Path | What |
|---|---|
| `cmd/rockgel-server/` | The program: `serve`, `migrate`, `cleanup` |
| `internal/server/` | The API: backups, mailboxes, invites, info |
| `internal/server/cleanup.go` | Deleting data past its limits (R11.9) |
| `internal/server/migrations/` | Database schema |
| `internal/server/api_test.go` | Tests, including each row of SRS Table 4.7 |
| `deploy/Caddyfile` | HTTPS, refusing plain HTTP, no access logs |
| `scripts/` | Test database, API check |

### Running the tests

The tests need a throwaway PostgreSQL database:

```bash
eval "$(scripts/test-db.sh)"
```

```bash
go test ./...
```

### Running locally without Docker

```bash
ROCKGEL_DATABASE_URL='postgres://localhost:5432/rockgel?sslmode=disable' ROCKGEL_DATABASE_USER=rockgel \
ROCKGEL_DATABASE_PASSWORD=... go run ./cmd/rockgel-server
```

This serves plain HTTP on port 8080, for development only. Put Caddy in front for anything else.

## Licence

Copyright (C) 2026 Elijah Dodge

GNU Affero General Public License, version 3 or later (AGPL-3.0-or-later); the full text is in
[LICENSE](LICENSE). If you run a modified copy of this
server for other people, you must offer them your modified source; set `ROCKGEL_SOURCE_URL` in `.env` to
where it is.
