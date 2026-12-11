<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Rockgel server API, version 1

This is the HTTPS API of the Rockgel server (SRS R11.8, R11.12). Both apps follow it, and any server that
implements it can be chosen under "Use your own server" (R11.11). How the phones use these calls to sync is
in [sync-protocol.md](sync-protocol.md).

The server is zero-knowledge: everything it stores was encrypted on a phone with keys it never has. It has
no accounts, and it never sees names, planning data, recovery codes, group secrets or invite secrets.

## Conventions

- **HTTPS only.** Plain HTTP connections are closed without a response.
- **Binary values** (keys, ids, tokens, message bodies inside JSON) are **base64url without padding**.
- **Errors** have a JSON body `{"error": "<short message>"}`. The message never repeats request data.
- **Times** are ISO 8601 in UTC, e.g. `2027-04-17T14:03:00Z`.

## Access keys

Every request except `GET /v1/info`, the invite page `GET /join`, and the two calls of someone joining (see
[Invites](#invites)) carries an access key:

```
Authorization: Bearer <32-byte key, base64url>
```

The server stores only `SHA-256(key)`. There are two kinds of key, and a key keeps its kind for life:

| Kind | Derived from | Used for |
|---|---|---|
| Backup key | The recovery code (below) | `/v1/backups` |
| Sync key | A secret kept on one phone; each phone has its own ([sync-protocol.md](sync-protocol.md#keys)) | `/v1/mailboxes`, `/v1/invites` |

A key becomes known to the server the first time it is used to upload a backup, to create a mailbox, or when
a mailbox owner grants it access. A **sync key is forgotten as soon as it has no access to any mailbox**, so
a key whose mailbox was deleted gets `401`.

### The backup key

Both apps derive it the same way, so a backup made on either phone can be found and restored from the other
(R11.7e). `code` is the 24-character recovery code (R10.5) with spaces and dashes removed, in upper case,
encoded as UTF-8.

```
master    = PBKDF2-HMAC-SHA256(password = code, salt = "rockgel/cloud/v1", iterations = 600000, length = 32)
backupKey = HKDF-SHA256(ikm = master, salt = empty, info = "rockgel/cloud/access-key", length = 32)
```

The salt is fixed because there is no account to store one in. The slow PBKDF2 step runs on the phone, so a
copy of the server's database can't be used to guess recovery codes cheaply. The backup file itself is
encrypted with the recovery code as R10.5 describes before it is uploaded (R11.7h); the server never decrypts
it.

## Limits

| Limit | Value | Answer when exceeded |
|---|---|---|
| Requests per minute, per access key or invite token | 60 | `429 Too Many Requests` |
| Backup size | 32 MiB (33,554,432 bytes) | `413 Content Too Large` |
| Sync message size | 4 MiB | `413 Content Too Large` |
| Join request or approval size | 64 KiB | `413 Content Too Large` |
| Backups kept per key | 3 newest | Older ones are deleted on upload |
| Messages per fetch | 100, and about 1 MiB (always at least one message) | `more: true` in the answer |
| Data stored on the whole server | Set by whoever runs it (`ROCKGEL_MAX_STORAGE_MB`), so the disk never fills | `507 Insufficient Storage` on uploads, sends and invite requests or approvals; reading and deleting still work |
| Time to send a request or read an answer | 1 minute to send, 2 to read; 15 minutes each for a backup | The connection is closed |

## Data kept, and for how long (R11.9)

| Data | Deleted |
|---|---|
| Backups | All but the 3 newest per key; all of them when the key is unused for 6 months |
| Mailboxes, their grants and readers | When deleted by an owner, or unused for 6 months |
| Messages | When every registered reader has acknowledged them, or after 30 days |
| Invites | When the joiner confirms the welcome, when declined or cancelled, an hour after the welcome was first collected, or 72 hours after creation |
| Access keys | When unused for 6 months; sync keys also when they open no mailbox |

"Used" means any request with that key or on that mailbox. The server records only the day of last use.
A clean-up job runs every hour.

---

## Server information

### `GET /v1/info`

No key. The apps call this before saving a server address (R11.11b): the address is accepted only if this
answers over HTTPS with `service` equal to `rockgel-server` and an `apiVersion` the app supports.

```json
{
  "service": "rockgel-server",
  "apiVersion": 1,
  "serverVersion": "0.2.22",
  "maxBackupBytes": 33554432,
  "maxMessageBytes": 4194304,
  "backupsKept": 3,
  "requestsPerMinute": 60,
  "source": "https://github.com/ej6612/rockgel-server"
}
```

## Invite page

### `GET /join`

No key. The page an invite link opens in a browser (R11.2c, R11.8f). An invite link is
`https://<server>/join#v1.<S>` ([sync-protocol.md](sync-protocol.md#the-invite)); browsers never send the part
after the `#` to a server, so the server never sees the invite's secret `S` (R11.6d). The server answers
every request for `/join` with the same static HTML page, whose own script reads `S` in the browser and
offers:

- **Open in Rockgel**: a `rockgel://join/v1?server=<this server's address>&s=<S>` link, which opens the
  invite in the app if it is installed;
- **Copy invite link**, to paste into "Join a wedding" in the app;
- where to get the Android and iPhone apps, for someone who doesn't have Rockgel yet.

A link with no `#v1.` part, or a malformed one, shows a message asking for the whole link again.

The page loads nothing from any host and can't send anything: its `Content-Security-Policy` is
`default-src 'none'`, with only its own inline script and style allowed by hash, and `connect-src`,
`form-action`, `base-uri` and `frame-ancestors` all `'none'`. It also sends `Referrer-Policy: no-referrer`
and `X-Robots-Tag: noindex`. No universal links (Apple) or App Links (Google) are used, so the server serves
no `apple-app-site-association` or `assetlinks.json` file, and neither company checks the address.

Like any request, opening the page shows the server the visitor's IP address, which it doesn't log (R11.9e,
R11.10c).

---

## Backups

### `POST /v1/backups`: upload

Body: the encrypted backup file, `Content-Type: application/octet-stream`. Header
`Rockgel-Backup-Format: <integer>` gives the backup format version (R10.3). A new key is registered by its
first upload.

| Status | Meaning |
|---|---|
| `201 Created` | `{"id", "createdAt", "sizeBytes", "formatVersion"}` |
| `400` | Missing format header, or empty body |
| `401` | No key, or a malformed one |
| `403` | The key is a sync key |
| `413` | Over 32 MiB |
| `507` | The server is full (see Limits); try again later |

### `GET /v1/backups`: list

`200 OK` with `{"backups": [{"id", "createdAt", "sizeBytes", "formatVersion"}, ...]}`, newest first.
`401` for a key the server doesn't know: with a wrong recovery code the app shows no backups (R11.7c).

### `GET /v1/backups/{id}`: download

`200 OK` with the file as `application/octet-stream` and the `Rockgel-Backup-Format` header. `404` if this
key has no such backup.

### `DELETE /v1/backups/{id}`: delete one

`204 No Content`, or `404`.

### `DELETE /v1/backups`: delete all (R11.7d)

`204 No Content`. The key stays known, so a following list returns `{"backups": []}`.

---

## Mailboxes

A mailbox is a queue of encrypted, signed messages. Its 32-byte id is chosen by the phones, derived from a
secret the server never has. Each key's access to a mailbox is a **grant** with one role:

| Role | Send | Fetch and acknowledge | Register readers | Manage grants, delete |
|---|---|---|---|---|
| `owner` | ✓ | ✓ | ✓ | ✓ |
| `writer` | ✓ | ✓ | ✓ | |
| `reader` | | ✓ | ✓ | |
| `sender` | ✓ | | | |

A mailbox always keeps at least one owner. For every mailbox call:

| Status | Meaning |
|---|---|
| `401` | No key, a malformed key, or a key the server doesn't know (including a forgotten one) |
| `403` | A backup key, or a sync key with no suitable grant on this mailbox |
| `404` | No such mailbox |

### `PUT /v1/mailboxes/{mailbox}`: create

The caller's key becomes the owner. `201 Created`, or `200 OK` if the caller already owns it. `409` if it
exists with another owner.

### `DELETE /v1/mailboxes/{mailbox}`: delete (owner)

Deletes the mailbox with its messages, grants and readers. Keys left with no grant are forgotten.
`204 No Content`.

### `PUT /v1/mailboxes/{mailbox}/grants/{keyHash}`: grant access (owner)

`keyHash` is `SHA-256(key)`: the owner never sends the other key itself. Body: `{"role": "owner" | "writer" |
"reader" | "sender"}`. Replaces any earlier role for that key. `204 No Content`; `409` if the hash belongs to a backup
key, or if the change would leave no owner.

### `DELETE /v1/mailboxes/{mailbox}/grants/{keyHash}`: remove access (owner)

`204 No Content`; `409` if it would leave no owner.

### `PUT /v1/mailboxes/{mailbox}/readers/{reader}`: register a receiving device (owner, writer, reader)

`reader` is a random 16-byte id the device chooses for this mailbox, and means nothing elsewhere. The device
receives messages sent from now on: `200 OK` with `{"ackedSeq": <n>}`, the last sequence number it is treated
as having. Registering again changes nothing. Messages are kept until every registered reader acknowledges
them, or for 30 days.

### `DELETE /v1/mailboxes/{mailbox}/readers/{reader}` (owner, writer, reader)

The device leaves. Messages only it was waiting for are deleted. `204 No Content`.

### `POST /v1/mailboxes/{mailbox}/messages`: send (owner, writer, sender)

Body: one encrypted message, `application/octet-stream`, up to 4 MiB. `201 Created` with `{"seq": <n>}`.
Sequence numbers start at 1 and increase by one per message in each mailbox.

### `GET /v1/mailboxes/{mailbox}/messages?after=<seq>&limit=<n>`: fetch (owner, writer, reader)

Messages with a sequence number above `after` (default 0), oldest first, at most `limit` (default and
maximum 100) and about 1 MiB in all. A page always holds at least one message, however big. `more` is
`true` when further messages are waiting; fetch again with `after` set to the last `seq` received:

```json
{ "messages": [ { "seq": 41, "body": "<base64url>" } ], "more": false }
```

Nothing else is returned: no sender and no time.

### `POST /v1/mailboxes/{mailbox}/ack`: acknowledge (owner, writer, reader)

Body: `{"reader": "<reader id>", "upTo": <seq>}`. Records that this device has every message up to `upTo`,
then deletes messages every reader has. `204 No Content`; `404` if the reader isn't registered.

---

## Invites

An invite link carries a one-time secret `S` that the server never sees (R11.6d). From it both phones derive
an invite token `T` ([sync-protocol.md](sync-protocol.md#joining)); the server stores only `SHA-256(T)`.

The person joining has no access key yet, so **for the joiner's two calls the token is the credential**:
whoever has the link can send one join request, but nothing is shared until the inviter approves after
comparing the 6-digit code (R11.2d).

An unknown, used, declined, cancelled or expired token gets **`410 Gone`** in every case, so the server
reveals nothing about which invites exist.

**Retrying.** If no answer arrives (the connection dropped), repeat the call with exactly the same body: a
repeated join request, approval or collection gets the same answer as the first. A different join request
or approval is refused, so an invite still works only once.

### `POST /v1/invites`: create (inviter, sync key)

Body: `{"token": "<T>"}`. The invite expires in 72 hours. `201 Created` with `{"expiresAt"}`; `409` if the
token is already in use.

### `POST /v1/invites/{token}/request`: ask to join (joiner, no key)

Body: the encrypted join request, up to 64 KiB. Works once: `202 Accepted`, and `202` again for the same
bytes; `410` for a different request, or once the inviter has answered.

### `GET /v1/invites/{token}`: check for a request (inviter)

Only the key that created the invite, so only the inviting phone sees the request (R11.2d). `200 OK` with
`{"state": "open" | "requested" | "approved", "expiresAt", "joinRequest": "<base64url>" | null}`. `403` for
another key, `410` if gone.

### `POST /v1/invites/{token}/approve`: approve (inviter)

Body: the encrypted welcome for the joiner, up to 64 KiB. `204 No Content`, and `204` again for the same
bytes; `409` if nobody has asked to join yet, or if a different welcome was already sent.

### `POST /v1/invites/{token}/decline` and `DELETE /v1/invites/{token}`: decline or cancel (inviter)

Both end the invite at once. `204 No Content`.

### `GET /v1/invites/{token}/response`: wait for the answer (joiner, no key)

`202 Accepted` with `{"state": "open" | "requested"}` while waiting; `200 OK` with the encrypted welcome as
`application/octet-stream`; `410` if declined, cancelled, expired or already confirmed. The welcome can be
collected again until the joiner confirms it, or for one hour after it was first collected.

### `DELETE /v1/invites/{token}/response`: confirm the welcome arrived (joiner, no key)

Send once the welcome is stored on the phone. The invite is used and is deleted at once (R11.9c).
`204 No Content`; `409` if the invite hasn't been approved; `410` if it is already gone, which a repeated
confirmation can take as done.

---

## Checks against SRS Table 4.7

`scripts/api-check.sh` sends each request in Table 4.7 with curl to a running server and prints the answers.
The same cases run as automated tests in `internal/server/api_test.go`.
