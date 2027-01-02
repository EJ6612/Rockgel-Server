# Rockgel server

The server for Project Rockgel, a wedding planning app for Android and iPhone. It does these things, all off
until a user turns them on:

- **Online sync** (SRS R11.1–R11.6): the couple's devices and the people they share the plan with exchange
  changes through encrypted mailboxes.
- **Team cloud** (R11.7): one encrypted copy of each team's plan, kept up to date by the team's devices and
  loaded by every new member or device, with a backup on each day the plan changes (3 kept) that a partner
  can restore.
- **Accounts** (R12): partners, Day-of Coordinators and vendors who sync through the server sign in with a
  username and password, on up to 20 devices at once. Viewers need no account.
- **A web portal** (R12.8) at `/account`, where someone with an account sees their account, devices, sign-ins
  and teams, and deletes their team's data or their account, at once. It also serves the
  privacy policy (`/privacy`) and terms of use (`/terms`).

Plans stay **zero-knowledge**: the server stores and passes on only data encrypted on the devices, with keys it
never has. Passwords never reach it either: devices, and the portal's page, send only keys derived from them.
What the server does know is an account's username, its devices, its teams and roles, and a 30-day sign-in
history with IP addresses; no email address, phone number or real name. It uses no third-party services, and
anyone can run their own copy (R11.10, R11.11).

| Document | What's in it |
|---|---|
| [docs/cloud-api.md](docs/cloud-api.md) | The HTTPS API, every request and response |
| [docs/sync-protocol.md](docs/sync-protocol.md) | How the phones use it: keys, encryption, joining, removing members |
| [docs/privacy-server.md](docs/privacy-server.md) | What the server stores and for how long (served at `/privacy`) |
| [docs/terms-of-use.md](docs/terms-of-use.md) | The terms of use (served at `/terms`) |
| [REQUIREMENTS.md](REQUIREMENTS.md) | Which SRS requirements the server has met, is building, or hasn't started |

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

Check it with `curl https://<your domain>/v2/info`, and open `https://<your domain>/account` for the web portal. In the app, choose **Use your own server** on the
Sharing screen and enter `https://<your domain>`.

Updating: `git pull && docker compose up -d --build`. The database is migrated on start. The server also
makes a login pepper the first time; back it up (see [The login pepper](#the-login-pepper)).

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
   watching). Then, on your computer, open `https://<your domain>/v2/info`, and run the full check from a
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
curl -sk --resolve <your domain>:443:127.0.0.1 https://<your domain>/v2/info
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
quick; the API itself is small, because team cloud copies are streamed through it in 256 KiB pieces rather
than held whole. Measured with 8 phones each sending and then fetching 32 MiB copies at once, the API peaked at
22 MB. Messages are held whole, so large ones share a fixed amount of memory (`ROCKGEL_BODY_MEMORY_MB`: 24 MB, or
16 MB on the 1 GB settings) and wait their turn when it is taken. With 144 sends and fetches of 4 MiB messages and
12 team cloud updates of 32 MiB at once, the API peaked at 109 MB, or 75 MB on the 1 GB settings.

| | PostgreSQL | API | Caddy | Database connections | Team cloud copies moving at once |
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
leave out photos (SRS S4). Data unused for 6 months is deleted (R11.9d), so they count weddings that are
being planned or have just happened.

**Requests.** With the 1 GB settings limited to one CPU core, the server answered about 1,300 sync requests
a second before slowing down. A shared Linode core may be slower, so plan on about 500 a second.

| | Requests per wedding | Weddings at about 500 requests a second |
|---|---|---|
| Planning (phones sync about every 15 minutes, R11.4b) | 3–4 a minute | about 8,000 |
| Wedding day (each phone syncs about once a minute) | about 1 a second | about 500 on the same day |
| Wedding day, every phone at its 60-a-minute limit | about 13 a second | about 40 on the same day |

**Disk.** Team clouds take almost all of it: sync messages are deleted once fetched, or after 30 days.
Each wedding has one team cloud and keeps its 3 newest daily backups (R11.7e, R11.9a). A backup shares its data
with the copy it was made from, so a wedding stores at most 4 copies of its plan. Counting 4, plus half again
for space the database frees and reuses:

| Size of the plan | Per wedding | Weddings that fit |
|---|---|---|
| 100 KB (a large plan, as compressed text) | about 0.6 MB | about 30,000 |
| 500 KB (with long notes) | about 3 MB | about 6,000 |
| 32 MiB (the maximum, e.g. with photos) | about 200 MB | about 90 |

So for a typical plan the CPU, at about 8,000 weddings, is the limit before the disk; with long notes or
photos, the disk is. The server never lets the disk fill: past 10 GB of data on the 1 GB settings (25 GB on the 2 GB
settings; `ROCKGEL_MAX_STORAGE_MB` in `.env` changes it), new uploads are refused with `507` until the
clean-up or deletions free space, while everything already stored can still be read. Nobody can take all of that
room: the mailboxes one account made hold at most 256 MB (`ROCKGEL_MAX_ACCOUNT_MB`), and viewers, who have no
account, share a tenth of the total for their inboxes. Accounts are free, though, so if the server's log says
`storage cap reached` on a server with few weddings, look for a run of new accounts. Plan sizes here are estimated from the data model, not measured: check the size of a real
team cloud to refine them. A 2 GB server has more memory for PostgreSQL's cache but the same CPU and a larger
disk (50 GB on Linode at the time of writing), so it holds about twice as many team clouds.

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

This needs [Go](https://go.dev/dl/). It makes a few throwaway accounts with random usernames and deletes them
at the end. Run it at most once an hour from one address: one of its rows checks the limit of 5 new accounts
an hour from an address.

### Your privacy policy, terms of use and store links

The server serves `docs/privacy-server.md` and `docs/terms-of-use.md` at `/privacy` and `/terms`, and the app
links to them when someone creates an account. They describe the Rockgel server, including where it is hosted.
If you run a server for other people, write your own (Markdown, the same simple form), put them in a folder
mounted into the `server` container, and set `ROCKGEL_PRIVACY_FILE` and `ROCKGEL_TERMS_FILE` in `.env`.
`ROCKGEL_APP_LINKS` sets where the invite page and the portal send people to get the app; see `.env.example`.

### The login pepper

The server keys the stored hashes of every login and recovery key with a secret **pepper**
(docs/cloud-api.md, "Keys made from the password"), so a stolen copy of the database can't be used to test
password guesses. It makes the pepper the first time it starts, in the `server-secrets` volume
(`/secrets/login-pepper` in the container), away from the database.

- **Back it up**, but not next to database dumps: someone with both is back to testing guesses. To copy it out:
  `docker compose cp server:/secrets/login-pepper ./login-pepper` (then keep it somewhere safe and delete the copy).
- **Don't lose it.** Without the pepper nobody can sign in, and the server refuses to start rather than turn
  every sign-in away. Restoring a database also needs the pepper file from the same server.
- A server that ran without a pepper keys its existing hashes the first time it is given one; nobody has to
  sign in again. It can't be undone or changed afterwards.
- Outside Docker, set `ROCKGEL_LOGIN_PEPPER_FILE` to a file path. Without it the server stores plain SHA-256
  hashes and logs a warning at start-up.

### Accounts and the IP address

An account's sign-in history keeps the IP address of each sign-in for 30 days, and the server limits
sign-ins, new accounts and new viewers' inboxes per address (docs/cloud-api.md, Limits). While an account has too
many failed sign-ins, its password works only from the addresses in that history. Caddy passes the connecting address to the
server in `X-Real-IP` (`deploy/Caddyfile`), and nothing else records it: Caddy keeps no access log and the
server's log never includes addresses. If you put another proxy in front, make it set that header to the
connecting address and drop any the client sent.

## Development

Requires [Go](https://go.dev/dl/) 1.26 or later. The server uses Go's standard library for HTTP and
[pgx](https://github.com/jackc/pgx) for PostgreSQL; that is its only outside dependency, with no analytics,
error tracking, CDN or push service (T-R11b step 18). List the full set with `go list -m all`.

| Path | What |
|---|---|
| `cmd/rockgel-server/` | The program: `serve`, `migrate`, `cleanup` |
| `cmd/api-check/` | The check of a running server against SRS Table 4.7 |
| `internal/server/` | The API: accounts, mailboxes, team clouds, invites, info; and the invite page (`/join`, `joinpage/`) |
| `internal/server/accounts.go` | Accounts, sign-in, devices, approvals (R12) |
| `internal/server/portal.go`, `portal/` | The web portal (R12.8) |
| `internal/server/storage.go`, `memory.go` | Limits on stored data and on memory, so nobody can fill the server |
| `internal/server/cleanup.go` | Deleting data past its limits (R11.9) |
| `internal/server/migrations/` | Database schema |
| `internal/server/api_test.go`, `portal_test.go` | Tests, including each row of SRS Table 4.7 |
| `internal/server/security_*_test.go` | Security tests: access to every route, credentials, hostile input, privacy, the portal, races, and the deployment files |
| `docs/` | The API and protocol, and the privacy policy and terms of use the server serves |
| `deploy/Caddyfile` | HTTPS, refusing plain HTTP, no access logs |
| `e2e/` | Browser checks of the web portal (below) |
| `scripts/` | Test database, API check |

### Running the tests

The tests need a throwaway PostgreSQL database:

```bash
eval "$(scripts/test-db.sh)"
```

```bash
go test ./...
```

`security_access_test.go` lists every route with who may use it, and fails if a new one isn't added there. The
decoders and the policy pages also have fuzz tests, which can look for new inputs for as long as you like:

```bash
go test -run XXX -fuzz FuzzPolicyPage -fuzztime 1m -fuzzminimizetime 1x ./internal/server
```

### Browser checks of the web portal

`e2e/` drives the portal in Chromium, Firefox and WebKit with [Playwright](https://playwright.dev): signing
in with the password, the recovery code and approval, every page, signing a device out, deleting, and the
security headers at work (Trusted Types, Cross-Origin-Opener-Policy, no console errors), and the invite page.
Each test makes its own account. GitHub
Actions runs them (`.github/workflows/portal-browsers.yml`) whenever the server code, the served policies or
the checks change.

To run them yourself you need [Node.js](https://nodejs.org) 22, Go, `openssl`, and a throwaway database
named `rockgel_e2e`. `e2e/server.js` starts the server with HTTPS in front of it, since the portal's cookie is
`Secure`. With the test database container from `scripts/test-db.sh` running:

```bash
docker exec rockgel-test-db createdb -U rockgel rockgel_e2e
```

```bash
cd e2e && npm ci && npx playwright install --with-deps
```

```bash
ROCKGEL_E2E_DATABASE_URL='postgres://rockgel:rockgel@127.0.0.1:55432/rockgel_e2e?sslmode=disable' npx playwright test
```

Add `--project=chromium` for one browser. A failure leaves a trace in `e2e/test-results/` (open it with
`npx playwright show-trace`), and the server's log is in `e2e/server.log`.

### Running locally without Docker

```bash
ROCKGEL_DATABASE_URL='postgres://localhost:5432/rockgel?sslmode=disable' ROCKGEL_DATABASE_USER=rockgel \
ROCKGEL_DATABASE_PASSWORD=... go run ./cmd/rockgel-server
```

This serves plain HTTP on port 8080, for development only. Put Caddy in front for anything else. Browsers
allow the portal's password step on `http://localhost:8080/account`, but nowhere else without HTTPS.

## Licence

Copyright (C) 2026 Elijah Dodge

GNU Affero General Public License, version 3 or later (AGPL-3.0-or-later); the full text is in
[LICENSE](LICENSE). If you run a modified copy of this
server for other people, you must offer them your modified source; set `ROCKGEL_SOURCE_URL` in `.env` to
where it is.
