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

### Setting up on Linode, step by step

These steps were used for the first public Rockgel server. Other hosts work the same way: the parts that
differ are the firewall and DNS screens.

1. **Create the Linode.** In Cloud Manager, choose **Create** > **Linode**: an Ubuntu LTS image, the region
   nearest your users, and a plan (**Nanode 1 GB** is enough for thousands of weddings; see
   [Server size](#server-size)). Set a root password, and add your computer's SSH key
   (`cat ~/.ssh/id_ed25519.pub`; make one with `ssh-keygen -t ed25519` if you have none). Note the
   Linode's IPv4 and IPv6 addresses once it is running.

2. **Point a name at it.** At your domain's DNS provider, add an `A` record for a subdomain, such as
   `rockgel`, with the IPv4 address, and an `AAAA` record with the IPv6 address. A subdomain doesn't
   affect anything else on the domain, such as a GitHub Pages site. Check it from your computer;
   both should print the Linode's addresses:

   ```bash
   dig +short rockgel.example.org A
   ```

   ```bash
   dig +short rockgel.example.org AAAA
   ```

3. **Add a firewall.** Under **Firewalls**, create one with the inbound policy **Drop** and the outbound
   policy **Accept**, and add inbound rules that **Accept** TCP ports **22** (SSH), **80** and **443**
   from all IPv4 and IPv6 addresses. Then, on the firewall's **Linodes** tab, assign it to your Linode: a
   firewall does nothing until it is assigned. If you turn on `ufw` on the server as well, open the same
   ports there.

4. **Log in and update.** From your computer:

   ```bash
   ssh root@<the Linode's IPv4 address>
   ```

   ```bash
   apt update && apt upgrade -y
   ```

   If `ssh` hangs without asking anything, the firewall is blocking port 22 (step 3).

5. **Install Docker**, with Docker's install script, which also installs Docker Compose:

   ```bash
   curl -fsSL https://get.docker.com | sh
   ```

6. **On a 1 GB plan, add swap.** Run the two swap commands under [Server size](#server-size).

7. **Start the server.** Follow the start of this section: clone the repository, copy `.env.example` to
   `.env`, and set `ROCKGEL_DOMAIN` and `ROCKGEL_DB_PASSWORD` (`nano .env`). On a 1 GB plan, also
   uncomment the `COMPOSE_FILE` line. Then run `docker compose up -d`.

8. **Check it.** `docker compose ps` should show `db` healthy and `server` and `caddy` up. Caddy gets the
   HTTPS certificate in the first minute; follow it with `docker compose logs -f caddy` (Ctrl-C to stop
   watching). Then, on your computer, open `https://<your domain>/v1/info`, and run the full check from a
   copy of this repository:

   ```bash
   scripts/api-check.sh https://<your domain>
   ```

**If the certificate fails.** A Caddy log line with `Timeout during connect (likely firewall problem)`
means Let's Encrypt couldn't reach port 80: check that the firewall allows 80 and 443 and is assigned to
the Linode (step 3), and that the DNS records point at the Linode (step 2). Caddy waits longer after each
failed try, so once it's fixed, restart it to try again at once:

```bash
docker compose restart caddy
```

To check the server itself while the certificate is missing, ask it from the Linode, bypassing DNS and
the firewall:

```bash
curl -sk --resolve <your domain>:443:127.0.0.1 https://<your domain>/v1/info
```

**Afterwards.** Once logging in with your SSH key works, turn off password logins, so the server can't be
logged into by guessing the root password. Run this on the server, then check that `ssh` still logs you
in from a new terminal before closing the old one:

```bash
echo 'PasswordAuthentication no' > /etc/ssh/sshd_config.d/00-no-passwords.conf && systemctl restart ssh
```

Ubuntu installs security updates by itself. For Rockgel updates, see "Updating" above.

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
leave out photos (SRS S8). Data unused for 6 months is deleted (R11.9d), so they count weddings that are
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
disk is. The server never lets the disk fill: past 10 GB of data on the 1 GB settings (25 GB on the 2 GB
settings; `ROCKGEL_MAX_STORAGE_MB` in `.env` changes it), new uploads are refused with `507` until the
clean-up or deletions free space, while everything already stored can still be read. Backup sizes here are estimated from the data model, not measured: check the size of a real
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

Requires [Go](https://go.dev/dl/) 1.26 or later. The server uses Go's standard library for HTTP and
[pgx](https://github.com/jackc/pgx) for PostgreSQL; that is its only outside dependency, with no analytics,
error tracking, CDN or push service (T-R11b step 18). List the full set with `go list -m all`.

| Path | What |
|---|---|
| `cmd/rockgel-server/` | The program: `serve`, `migrate`, `cleanup` |
| `internal/server/` | The API: backups, mailboxes, invites, info; and the invite page (`/join`, `joinpage/`) |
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
