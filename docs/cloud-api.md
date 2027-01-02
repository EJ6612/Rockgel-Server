<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Rockgel server API, version 2

This is the HTTPS API of the Rockgel server (SRS R11.8, R11.12, R12). Both apps follow it, and any server that
implements it can be chosen under "Use your own server" (R11.11). How the devices use these calls to sync is
in [sync-protocol.md](sync-protocol.md).

The server can't read plans: everything it stores about a wedding was encrypted on a device with keys it
never has. It never sees passwords, recovery codes, real names, planning data, group secrets or invite
secrets.

Partners, Day-of Coordinators and vendors who sync through a server sign in with an **account**: a username
and a password (R12). For that, the server knows each account's username, its devices, which teams it is in
and with what role, and, for 30 days, where it signed in from. Viewers join without an account, and a device
used alone or only in a Wi-Fi-only team never contacts the server.

Version 2 replaces version 1, which had no accounts. Version 1 was never released, so nothing moves across.

**Team cloud.** Each group's [team cloud](#team-cloud-r117) (SRS R11.7, revision 19), one shared, encrypted
copy of the plan that the server backs up daily, replaces the per-account cloud backups that version 2 first
had: `/v2/backups` and the portal's "Delete my backups" are gone, and `/v2/info` gives `maxCloudBytes` and
`cloudBackupsKept` in place of `maxBackupBytes` and `backupsKept`. A server upgraded to this version deletes
any account backups it held.

## Conventions

- **HTTPS only.** Plain HTTP connections are closed without a response.
- **Binary values** (keys, ids, tokens, message bodies inside JSON) are **base64url without padding**, with the
  unused bits of the last character zero, as every encoder writes them. Any other spelling is refused.
- **Errors** have a JSON body `{"error": "<short message>"}`. The message never repeats request data.
- **Times** are ISO 8601 in UTC, e.g. `2027-04-17T14:03:00Z`.
- **Usernames** are 3 to 30 characters from `A–Z`, `a–z`, `0–9` and `_`. They are not case-sensitive:
  `JaneDoe88` and `janedoe88` are one account. The server keeps the spelling given at sign-up for display,
  and compares the lower-case form. A username can't be changed.

## Accounts

### Keys made from the password

The password never leaves the device (R12.3a). The device turns it into two keys: a **login key**, which it
sends, and an **unlock key**, which it keeps.

```
salt      = SHA-256("rockgel/account/v1/" || lower-case username, UTF-8)
master    = PBKDF2-HMAC-SHA256(password = the password in Unicode NFC, UTF-8; salt; iterations = 600000; length = 32)
loginKey  = HKDF(master, "rockgel/account/login")
unlockKey = HKDF(master, "rockgel/account/unlock")
```

`HKDF(k, label)` is as in [sync-protocol.md](sync-protocol.md#cryptography). The salt comes from the
username, so a device can derive both keys before it has talked to the server. PBKDF2 with SHA-256 is built
into Android (javax.crypto), iOS (CommonCrypto) and every browser (Web Crypto), so the web portal can sign in
without loading any code from elsewhere; 600,000 iterations follows OWASP's guidance for it.

The server never stores the login key, or even `SHA-256(loginKey)` as sent when the account is made. It
stores `HMAC-SHA256(pepper, "rockgel/login-hash" || SHA-256(loginKey))`, where the **pepper** is a secret of
at least 32 random bytes kept in a file outside the database (`ROCKGEL_LOGIN_PEPPER_FILE`). A copy of the
database alone then can't be used to test password guesses; someone with the pepper file as well could test
them at the cost of the PBKDF2 step, so the apps also require a password of at least 10 characters that isn't
on their list of common passwords (R12.2a). The pepper changes nothing for devices: they send the same values.

A server run without a pepper stores `SHA-256(loginKey)`. The first time it is given one, it keys every
stored hash at start-up, and from then on it refuses to start without the same pepper; the database holds an
HMAC of a fixed label under the pepper (`server_settings.login_pepper_check`) to tell.

The recovery code (R12.3c) works the same way: 24 characters in the form of the backup recovery code (R10.5),
with spaces and dashes removed and in upper case, then:

```
rmaster          = PBKDF2-HMAC-SHA256(code; salt = SHA-256("rockgel/account/recovery/v1/" || lower-case username); 600000; 32)
recoveryLoginKey = HKDF(rmaster, "rockgel/account/recovery-login")
recoveryUnlock   = HKDF(rmaster, "rockgel/account/recovery-unlock")
```

### The keyring

Each account has an **account key** `A`: 32 random bytes made by the device that created the account. `A`
encrypts the account's **keyring**, which holds its team secrets (with the earlier group secrets still needed
to open the team cloud's backups) and its identity keys ([sync-protocol.md](sync-protocol.md#the-keyring)).
The server stores:

- `keyring`: `0x01 || nonce || AES-GCM(A, nonce, keyring JSON, aad = "rockgel/keyring/v1")`;
- `wrappedByPassword`: `0x01 || nonce || AES-GCM(unlockKey, nonce, A, aad = "rockgel/account-key/password")`;
- `wrappedByRecovery`: the same with `recoveryUnlock` and `aad = "rockgel/account-key/recovery"`.

The keyring has a **version**, a number the server raises by one on every change. A device sends the version
it started from, so two devices can't overwrite each other's changes unseen (`409`, then it reads the
keyring again, merges and retries).

### Proof of work

Accounts are created only in the app (R12.2c). Before creating one, the app does a few seconds of work, which
costs a person nothing and makes creating many accounts slow:

```
find the smallest counter (8 bytes, big-endian) for which
SHA-256("rockgel/account/pow" || challenge || counter) starts with `bits` zero bits
```

The server sets `bits` (22 by default, about 4 million hashes). A challenge can be used once, within 10 minutes.

## Device keys

Every request except those listed as "no key" carries a **device key**:

```
Authorization: Bearer <32-byte key, base64url>
```

Each device makes its own device key from a secret that never leaves it
([sync-protocol.md](sync-protocol.md#keys)), and the server stores only `SHA-256(key)`. There are two kinds:

| Kind | Belongs to | Made by | Can use |
|---|---|---|---|
| **Account device** | An account | Creating the account or signing in on a device (below) | Everything its account can use: the account's mailbox grants (and with them its teams' team clouds), inbox, keyring, devices and approvals |
| **Viewer device** | Nothing else | A viewer's device, when it creates its inbox or a partner grants it access | Only the mailboxes granted to that key |

A viewer device key is forgotten as soon as it has no access to any mailbox, so a removed viewer gets `401`.
An account device key is forgotten when the device signs out, is signed out, or its account is deleted.

Every device has its own key, so the limit of 60 requests a minute applies to each device, and one device can
be signed out without touching the others (R12.4e).

## Limits

| Limit | Value | Answer when exceeded |
|---|---|---|
| Requests per minute, per device key, invite token, approval token or web portal session | 60 | `429 Too Many Requests` |
| New accounts per IP address | 5 an hour | `429` |
| New viewers' inboxes per IP address (made with a viewer device key; an account's don't count) | 30 an hour | `429` |
| Sign-in attempts per IP address | 20 a minute | `429` |
| Failed sign-ins with the password for one username, from one IP address | 10 an hour; then that address can't use that username's password until the hour is over | `429` |
| Failed sign-ins with the password for one username, from all addresses together | 100 an hour; then only addresses in the account's sign-in history can use its password until the hour is over | `429` |
| Failed sign-ins with the recovery code for one username, from one IP address | 10 an hour | `429` |
| Wrong passwords or recovery codes given to confirm a change, per device key or web portal session | 10 an hour | `429` |
| Team cloud size | 32 MiB (33,554,432 bytes) | `413 Content Too Large` |
| Sync message size | 4 MiB; 1 MiB to a personal inbox | `413 Content Too Large` |
| Messages waiting in a personal inbox | 1 MiB in all | `507 Insufficient Storage` until its owner has fetched them |
| Keyring size | 256 KiB | `413 Content Too Large` |
| Join request or approval size | 64 KiB | `413 Content Too Large` |
| Team cloud backups kept | 3 newest per team cloud, one for each day it changed | Older ones are deleted |
| Devices per account | 20 | `409` |
| Mailboxes made by one account and not deleted | 300 | `409` |
| Open invites per account | 200 | `409` |
| Grants on one mailbox | 500; 10 on a personal inbox | `409` |
| Readers on one mailbox for one device | 5 | `409` |
| Messages per fetch | 100, and about 1 MiB (always at least one message) | `more: true` in the answer |
| Data stored on the whole server | Set by whoever runs it (`ROCKGEL_MAX_STORAGE_MB`), so the disk never fills | `507 Insufficient Storage` on team cloud updates, sends, new accounts and invite requests or approvals; reading and deleting still work |
| Data stored for one account: the team clouds, backups and messages in the mailboxes it made, and its invites | 256 MiB | `507` for anyone adding to them, until some is deleted or fetched |
| Data stored in viewers' inboxes, all together | A tenth of the whole server's | `507` |
| Memory for large messages, keyrings, join requests and approvals being sent or received at once | 24 MiB on the whole server, 8 MiB for one account | The request waits up to 20 seconds for its turn, then `503 Service Unavailable`: try again in a moment |
| Time to send a request or read an answer | 1 minute to send, 2 to read; 15 minutes each for a team cloud or one of its backups | The connection is closed |

A mailbox's data counts toward the account that made it, whoever else owns it or sends to it. Once that account
is deleted, the mailbox has the same limit to itself. Messages and invites count 256 bytes each on top of their
data. A device that gets `507` for its own account can make room by deleting mailboxes it no longer needs, such
as the old group mailbox after the group's secret was replaced.

Anyone can try to sign in with someone else's username, so wrong passwords block only where they come from. The
recovery code, which is too long to guess, works from any address that hasn't itself failed with it 10 times. A
signed-in device can always confirm a change, such as signing out a stolen device, whatever others have tried.
The limits treat a username that doesn't exist like any other.

The limits by IP address and username can be changed by whoever runs the server, with
`ROCKGEL_ACCOUNTS_PER_IP_HOUR`, `ROCKGEL_INBOXES_PER_IP_HOUR`, `ROCKGEL_SIGN_INS_PER_IP_MINUTE` and
`ROCKGEL_FAILED_SIGN_INS_PER_HOUR` (which sets all four limits on failures; the one for all addresses together is
10 times as high), the storage for one account with `ROCKGEL_MAX_ACCOUNT_MB`, and the memory for
large bodies with `ROCKGEL_BODY_MEMORY_MB`. The limits by IP address and username
are counted in memory only, for an hour at most. All the addresses of one IPv6 /64 network, which one home or
server has to itself, count as one. Behind an HTTPS proxy, the server
takes the address from the header named by `ROCKGEL_CLIENT_IP_HEADER` (`X-Real-IP` with the Caddy set-up in
this repository, which sets it to the connecting address and drops any the client sent).

## Data kept, and for how long (R11.9, R12)

| Data | Deleted |
|---|---|
| Accounts: username, hashes of the login and recovery keys, the encrypted keyring and account key, the approval setting, the day of sign-up and of last use | When the account is deleted (at once, R12.7), or unused for 12 months, with everything below that belongs to it |
| Devices: id, name, platform, hash of the device key, the day it signed in and was last used | When it signs out or is signed out, when its account is deleted, or unused for 6 months |
| Sign-in history: time, IP address, and the device or "web portal" | After 30 days |
| Team cloud | With its group mailbox |
| Team cloud backups | All but the 3 newest per team cloud; all of them with the group mailbox |
| Mailboxes, which account made each, their grants and readers | When deleted by an owner, when their last owner's account is deleted, or unused for 6 months |
| Messages | When every registered reader has acknowledged them, or after 30 days |
| Invites | When the joiner confirms the welcome, when declined or cancelled, an hour after the welcome was first collected, or 72 hours after creation |
| Sign-in approvals | When answered, or after 10 minutes |
| Web portal sessions (a hash of the session token) | At sign-out, after 30 minutes without use, or 12 hours after sign-in |
| Viewer device keys | When unused for 6 months, or when they open no mailbox |
| Inbox send keys | With their inbox, or when their grant is removed. They are used only when a new group secret is sent, so they don't expire on their own while their inbox is in use |

"Used" means any request with that key or on that mailbox, or a sign-in. The server records only the day of
last use. A clean-up job runs every hour. The server's logs never record IP addresses or request contents
(R11.9e); IP addresses are kept only in the sign-in history and the in-memory limits above.

---

## Server information

### `GET /v2/info`

No key. The apps call this before saving a server address (R11.11b): the address is accepted only if this
answers over HTTPS with `service` equal to `rockgel-server` and an `apiVersion` the app supports.

```json
{
  "service": "rockgel-server",
  "apiVersion": 2,
  "serverVersion": "0.2.49",
  "maxCloudBytes": 33554432,
  "maxMessageBytes": 4194304,
  "cloudBackupsKept": 3,
  "requestsPerMinute": 60,
  "source": "https://github.com/ej6612/rockgel-server",
  "portal": "https://rockgel.ej6612.dev/account",
  "privacyPolicy": "https://rockgel.ej6612.dev/privacy",
  "termsOfUse": "https://rockgel.ej6612.dev/terms"
}
```

The app links to the privacy policy and terms of use from here on its consent screen (R14.5) and when
creating an account (R12.2).

## Invite page

### `GET /join`

No key. The page an invite link opens in a browser (R11.2c, R11.8f). An invite link is
`https://<server>/join#v2.<role>.<S>` ([sync-protocol.md](sync-protocol.md#the-invite)); browsers never send
the part after the `#` to a server, so the server never sees the invite's secret `S` (R11.6d). The server
answers every request for `/join` with the same static HTML page, whose own script reads the link in the
browser, says which role the invite is for, and offers:

- **Open in Rockgel**: a `rockgel://join/v2?server=<this server's address>&r=<role>&s=<S>` link, which opens
  the invite in the app if it is installed;
- **Copy invite link**, to paste into "I have an invite" in the app;
- where to get the app (App Store, Google Play and F-Droid), for someone who doesn't have Rockgel yet.

A link with no `#v2.` part, or a malformed one, shows a message asking for the whole link again.

The page loads nothing from any host and can't send anything: its `Content-Security-Policy` is
`default-src 'none'`, with only its own inline script and style allowed by hash, `img-src data:` for its icon
(which is in the page, so browsers don't fetch `/favicon.ico`), and `connect-src`, `form-action`, `base-uri` and
`frame-ancestors` all `'none'`. It also sends `Referrer-Policy: no-referrer`
and `X-Robots-Tag: noindex`. No universal links (Apple) or App Links (Google) are used, so the server serves
no `apple-app-site-association` or `assetlinks.json` file, and neither company checks the address.

Like any request, opening the page shows the server the visitor's IP address, which it doesn't log (R11.9e,
R11.10c).

---

## Creating an account and signing in

### `GET /v2/accounts/challenge`: get a proof-of-work challenge

No key. `200 OK` with `{"challenge": "<16 bytes>", "bits": 22, "expiresAt"}`.

### `POST /v2/accounts`: create an account (in the app only, R12.2)

No key. Body:

```json
{
  "username": "JaneDoe88",
  "challenge": "<from the call above>",
  "counter": "<8 bytes>",
  "loginKeyHash": "<SHA-256(loginKey)>",
  "recoveryKeyHash": "<SHA-256(recoveryLoginKey)>",
  "wrappedByPassword": "<...>",
  "wrappedByRecovery": "<...>",
  "keyring": "<...>",
  "device": { "id": "<16 random bytes>", "keyHash": "<SHA-256(device key)>", "name": "Pixel 8", "platform": "android" }
}
```

`platform` is `android`, `ios` or `other`; `name` is up to 40 characters, chosen by the user (the app suggests
the model). The device in the request is the account's first device, signed in at once.

| Status | Meaning |
|---|---|
| `201 Created` | `{"accountId": "<16 bytes>", "keyringVersion": 1}` |
| `400` | A malformed field or username |
| `403` | The challenge is unknown, expired or used, or the counter doesn't meet it |
| `409` | That username is taken |
| `429` | Too many new accounts from this IP address |
| `503` | The server is busy (see [Limits](#limits)); try again in a moment |
| `507` | The server is full |

### `POST /v2/sessions`: sign in on a device (R12.4)

No key. Body: `{"username", "loginKey" or "recoveryLoginKey", "device": {"id", "keyHash", "name", "platform"}}`.
The server hashes the key it receives and compares.

- With the password, and the account's approval setting off: `201 Created` with
  `{"accountId", "wrappedByPassword", "keyring", "keyringVersion"}`. The device is signed in and its key works
  from now on.
- With the password, and the setting on (R12.5): `202 Accepted` with
  `{"approval": "<32-byte token>", "code": "123456", "expiresAt"}`. The device shows the code and waits; see
  [Approvals](#approvals).
- With the recovery code: `201 Created` with `{"accountId", "wrappedByRecovery", "keyring", "keyringVersion"}`,
  without approval: the recovery code is the way back in when no device is left. The app then asks for a new
  password ([Changing the password](#put-v2accountpassword-change-the-password)).

`401` for an unknown username or a wrong password or code, the same in every case. `429` after too many of them
([Limits](#limits)): the app offers the recovery code, which has a limit of its own. `409` if the account already
has 20 devices. Every successful sign-in is added to the sign-in history.

### `GET /v2/sessions/{approval}`: wait for approval (no key)

`202 Accepted` while waiting; `201 Created` with the same body as a sign-in once a signed-in device approves;
`410 Gone` if it was declined or expired. The device asks every few seconds while its screen is open.

### `DELETE /v2/sessions/self`: sign out this device

The device's key is forgotten at once. `204 No Content`.

## The account

All of these need an account device key; a viewer device key gets `403`.

### `GET /v2/account`

```json
{
  "accountId": "...", "username": "JaneDoe88", "createdAt": "...", "requireApproval": false,
  "devices": [ { "id": "...", "name": "Pixel 8", "platform": "android", "signedInAt": "...", "lastUsed": "2027-04-01", "current": true } ],
  "signIns": [ { "at": "...", "ip": "203.0.113.7", "via": "Pixel 8" } ]
}
```

`via` is a device's name or `web portal`. The sign-in history covers the last 30 days.

### `GET /v2/account/keyring` and `PUT /v2/account/keyring`

`GET` answers `{"keyring", "keyringVersion"}`. `PUT` takes `{"keyring", "baseVersion"}` and answers
`{"keyringVersion"}`, or `409` with the current version if `baseVersion` isn't it.

### `PUT /v2/account/password`: change the password

Body: `{"currentLoginKey" or "recoveryLoginKey", "newLoginKeyHash", "wrappedByPassword"}`: changing the password
needs the current password or the recovery code, even on a signed-in device (R12.6). `204 No Content`; `401` if
the proof is wrong. Other devices stay signed in.

### `PUT /v2/account/recovery`: replace the recovery code

Body: `{"currentLoginKey", "recoveryKeyHash", "wrappedByRecovery"}`. `204`; `401` if the password is wrong.

### `PUT /v2/account/settings`

Body: `{"requireApproval": true | false}`. Turning approval **off** also needs `"currentLoginKey"`; turning it on
doesn't. `204`; `401` if the password is wrong.

### `PUT /v2/account/devices/self`

Body: `{"name"}`. Renames this device. `204`.

### `DELETE /v2/account/devices/{id}`: sign out another device (R12.4e)

Body: `{"currentLoginKey"}`. That device's key and readers are deleted at once. `204`; `401` if the password is
wrong; `404` for no such device. The account's teams then replace their secret
([sync-protocol.md](sync-protocol.md#signing-out-a-device)).

### `DELETE /v2/account`: delete the account (R12.7)

Body: `{"currentLoginKey"}`. Deletes, at once and with no way back:

- the account, its keyring, wrapped keys, settings and sign-in history;
- every device of the account, its personal inbox and its pending approvals;
- every mailbox grant of the account. A mailbox left with no owner is deleted with its messages, and a group
  mailbox with its team cloud and backups.

`204 No Content`; `401` if the password is wrong. The account's teams learn of it from the
[member list](#get-v2mailboxesmailboxmembers-who-may-use-a-mailbox), and a remaining partner's device replaces
the group's secret ([sync-protocol.md](sync-protocol.md#leaving)).

## Approvals

Only when the account's approval setting is on (R12.5): signing in on a new device, or to the web portal,
also needs a yes from a signed-in device. There is no push service (R11.4c), so a signed-in device sees a
request when its user opens the app or the account screen.

### `GET /v2/account/approvals`

`200 OK` with `{"approvals": [{"id", "kind": "device" | "portal", "name": "<device name, or web portal>", "ip", "code", "expiresAt"}]}`.

### `POST /v2/account/approvals/{id}`

Body: `{"approve": true | false}`. The user approves only once the code matches the one on the device or page
asking to sign in. `204`; `410` if it already expired.

---

## Mailboxes

A mailbox is a queue of encrypted, signed messages. Its 32-byte id is chosen by the devices, derived from a
secret the server never has. It has a **kind**, set when it is created and fixed:

| Kind | What it is |
|---|---|
| `group` | A team's group mailbox (one per epoch) |
| `vendor` | One vendor account's share of the plan |
| `inbox` | A member's personal inbox |

Access to a mailbox is a **grant** with one role, given either to an **account** (every device signed into it
uses the grant) or to a **key** (a viewer's device key, or an inbox send key):

| Role | Send | Fetch and acknowledge | Register readers | Manage grants, delete |
|---|---|---|---|---|
| `owner` | ✓ | ✓ | ✓ | ✓ |
| `writer` | ✓ | ✓ | ✓ | |
| `reader` | | ✓ | ✓ | |
| `sender` | ✓ | | | |

Which grants each kind allows, so that partners, coordinators and vendors always have accounts (R12.1a):

| Kind | `owner` | `writer` | `reader` | `sender` |
|---|---|---|---|---|
| `group` | Accounts (partners) | Accounts (the coordinator) | Accounts or viewer device keys | — |
| `vendor` | Accounts (partners, coordinator) | — | Accounts (the vendor) | — |
| `inbox` | The account, or the viewer device key, that created it | — | — | Keys (the inbox send key) |

A grant that breaks this table gets `409`. A mailbox always keeps at least one owner. For every mailbox call:

| Status | Meaning |
|---|---|
| `401` | No key, a malformed key, or a key the server doesn't know (including a forgotten one) |
| `403` | A key with no suitable grant on this mailbox |
| `404` | No such mailbox |

### `PUT /v2/mailboxes/{mailbox}`: create

Body: `{"kind": "group" | "vendor" | "inbox"}`. For `group` and `vendor`, the caller's account becomes the
owner (a viewer device key gets `403`). For `inbox`, the caller's account, or its viewer device key, becomes
the owner; an account, or a viewer device key, has one inbox. `201 Created`, or `200 OK` if the caller already
owns it. `409` if it exists with another owner or kind, or if the caller has an inbox or too many mailboxes
already ([Limits](#limits)). `429` for too many new viewers' inboxes from one IP address.

### `DELETE /v2/mailboxes/{mailbox}`: delete (owner)

Deletes the mailbox with its messages, grants and readers, and a group mailbox with its team cloud and
backups too. Viewer device keys left with no grant are forgotten. `204 No Content`.

### `PUT /v2/mailboxes/{mailbox}/grants/accounts/{accountId}` and `.../grants/keys/{keyHash}`: grant access (owner)

Body: `{"role": "owner" | "writer" | "reader" | "sender"}`. Replaces any earlier role. `keyHash` is
`SHA-256(key)`: the owner never sends the other key itself. `204 No Content`; `404` for an unknown account;
`409` if the grant breaks the table above, would leave no owner, or is one too many ([Limits](#limits)).

### `DELETE /v2/mailboxes/{mailbox}/grants/accounts/{accountId}` and `.../grants/keys/{keyHash}`: remove access (owner)

The account's devices' readers here, or the key's, go too, and messages only they were waiting for are
deleted. `204 No Content`; `409` if it would leave no owner.

### `GET /v2/mailboxes/{mailbox}/members`: who may use a mailbox

Owner, writer or reader. Lists the grants, so devices can tell when an account was deleted or a device signed
out, which only the server knows (R12.4e, R12.7c):

```json
{
  "accounts": [ { "accountId": "...", "username": "JaneDoe88", "role": "owner", "devices": ["<device id>", "..."] } ],
  "keys": [ { "keyHash": "...", "role": "reader" } ]
}
```

### `PUT /v2/mailboxes/{mailbox}/readers/{reader}`: register a receiving device (owner, writer, reader)

`reader` is a random 16-byte id chosen for this mailbox, meaning nothing elsewhere. Messages sent from now on
are kept for it: `200 OK` with `{"ackedSeq": <n>}`, the last sequence number it is treated as having.
Registering again changes nothing. Messages are kept until every registered reader acknowledges them, or for 30
days.

A reader belongs to a device: with no body, the device making the call. An owner may register a reader for
another member's device, so messages are kept for it from that moment
([sync-protocol.md](sync-protocol.md#removing-a-member-r116f)), with the body `{"accountId", "deviceId"}` (a
device signed into an account with a grant here) or `{"keyHash"}` (a viewer's device key with a grant here).
`403` for a non-owner registering for someone else; `409` if that device has no access to the mailbox, or already has 5
readers there. A device's readers are deleted when it signs out or is signed out, and its key's when the key is forgotten.

### `DELETE /v2/mailboxes/{mailbox}/readers/{reader}` (owner, writer, reader)

The reader leaves. Messages only it was waiting for are deleted. Only the reader's own device, or an owner, can
remove it; from anyone else the call changes nothing. `204 No Content`.

### `POST /v2/mailboxes/{mailbox}/messages`: send (owner, writer, sender)

Body: one encrypted message, `application/octet-stream`, up to 4 MiB, or 1 MiB for an inbox. `201 Created` with
`{"seq": <n>}`. Sequence numbers start at 1 and increase by one per message in each mailbox. After any other
answer nothing was stored: on `503`, or on `507` because an inbox or the server is full, keep the message and
send it again later ([Limits](#limits)).

### `GET /v2/mailboxes/{mailbox}/messages?after=<seq>&limit=<n>`: fetch (owner, writer, reader)

Messages with a sequence number above `after` (default 0), oldest first, at most `limit` (default and
maximum 100) and about 1 MiB in all. A page always holds at least one message, however big. `more` is
`true` when further messages are waiting; fetch again with `after` set to the last `seq` received:

```json
{ "messages": [ { "seq": 41, "body": "<base64url>" } ], "more": false }
```

Nothing else is returned: no sender and no time. `503` if the server is too busy to send a large page; try again
in a moment.

### `POST /v2/mailboxes/{mailbox}/ack`: acknowledge (owner, writer, reader)

Body: `{"reader": "<reader id>", "upTo": <seq>}`. Records that this reader has every message up to `upTo`,
then deletes messages every reader has. Only the reader's own device can acknowledge for it. `204 No Content`;
`404` if the reader isn't registered, or belongs to another device.

---

## Team cloud (R11.7)

Each server-first group has one **team cloud**: an encrypted copy of its whole plan, kept with its group
mailbox and belonging to the group rather than to any one account. The devices keep it up to date themselves
([sync-protocol.md](sync-protocol.md#the-team-cloud-r117)), so nobody uploads or downloads it by hand. It is
encrypted with a key from the group's secret, which the server never has, and the server makes the daily
backups by copying the encrypted bytes as they are.

Only a mailbox of kind `group` has a team cloud; these calls on any other kind get `409`. Access follows the
caller's grant on the group mailbox:

| Role | Read, list and download backups | Update | Restore a backup, move backups |
|---|---|---|---|
| `owner` (partners' accounts) | ✓ | ✓ | ✓ |
| `writer` (the coordinator's account) | ✓ | ✓ | |
| `reader` (viewers' device keys) | ✓ | | |

A vendor's account has no grant on the group mailbox, so its devices get `403` (R11.7c), and only partners
can restore (R11.7f). Every call can also answer `401`, `403` and `404` as for any [mailbox](#mailboxes) call.

### `GET /v2/mailboxes/{mailbox}/cloud`: read (owner, writer, reader)

`200 OK` with the encrypted team cloud as `application/octet-stream`, and the headers
`Rockgel-Cloud-Version: <n>` and `Rockgel-Cloud-Epoch: <n>`. `404` with `{"error": "no team cloud yet"}` if
nothing has been uploaded.

### `PUT /v2/mailboxes/{mailbox}/cloud`: update (owner, writer)

Body: the new encrypted team cloud, `application/octet-stream`, up to 32 MiB. Headers:

- `Rockgel-Cloud-Base: <n>`: the version this copy was made from, `0` for the first upload;
- `Rockgel-Cloud-Epoch: <n>`: the group epoch it is encrypted for, shown in the list of backups so a device
  knows which group secret opens each one.

| Status | Meaning |
|---|---|
| `200 OK` | `{"version": <n>, "sizeBytes": <n>}`. The version goes up by one with each update |
| `400` | A missing or malformed header, or an empty body |
| `409` | `Rockgel-Cloud-Base` isn't the current version: another device updated it first. Read the newer copy, merge, and try again (or the mailbox isn't a group mailbox) |
| `413` | Over 32 MiB |
| `507` | The server is full, or the account that made the group mailbox has no room left (see [Limits](#limits)) |

The body streams into the database as it arrives. An interrupted or refused upload leaves the current version
as it was.

### Daily backups

The server keeps a copy of the team cloud as it stood at the end of each day (UTC) on which it changed, and
only the 3 newest (R11.7e, R11.9a). It makes the copy at the first update on a later day, or in its hourly
clean-up, whichever comes first. A day with no update makes no backup, so the 3 kept are always different
versions.

### `GET /v2/mailboxes/{mailbox}/cloud/backups`: list (owner, writer, reader)

`200 OK` with `{"backups": [{"id", "day", "version", "epoch", "sizeBytes"}, ...]}`, newest first. `day` is the
date, e.g. `2027-04-16`, whose last copy the backup holds. The Backup & restore screen of every partner, the
coordinator and every viewer lists these (R11.7f).

### `GET /v2/mailboxes/{mailbox}/cloud/backups/{id}`: download (owner, writer, reader)

`200 OK` with the encrypted copy and the same headers as a read. `404` if this team cloud has no such backup.

### `POST /v2/mailboxes/{mailbox}/cloud/restore`: restore a backup (owner)

The partner's device downloads the backup, opens it, and encrypts it again for the current epoch
([sync-protocol.md](sync-protocol.md#restoring-a-backup)), then sends it here. Body and headers as for an
update, plus `Rockgel-Restore-From: <backup id>`. The server checks that the backup exists and stores the body
as the next version; the backups themselves are kept as they are.

`200 OK` as for an update. `403` for a writer or reader. `404` for an unknown backup id. `409`, `413` and `507`
as for an update.

### `POST /v2/mailboxes/{mailbox}/cloud/move`: keep the backups when the group moves (owner of both)

When the group secret is replaced, the group moves to a new group mailbox (R11.6f). Body:
`{"from": "<old group mailbox id>"}`. Moves the old mailbox's team cloud backups to this one, so they outlive
the old mailbox; the 3 newest are kept. The current team cloud isn't moved: the device uploads it again,
encrypted for the new epoch. Where both mailboxes have a backup of the same day, this mailbox's is kept.
`204 No Content`; `400` if `from` isn't a mailbox id or is this mailbox; `403` unless the caller's account owns
both; `404` if the old mailbox doesn't exist; `409` if either isn't a group mailbox; `507` if another account made
the old mailbox and the backups don't fit in this one's room ([Limits](#limits)), and nothing is moved.

---

## Invites

An invite link carries a one-time secret `S` that the server never sees (R11.6d). From it both devices derive
an invite token `T` ([sync-protocol.md](sync-protocol.md#joining)); the server stores only `SHA-256(T)`.

The person joining has no access to the team yet, so **for the joiner's calls the token is the credential**:
whoever has the link can send one join request, but nothing is shared until the inviter approves after
comparing the 6-digit code (R11.2d). Someone invited as a partner, coordinator or vendor signs in or creates an
account first (R12.1a), so the inviter can grant their account; the server refuses to grant those roles to a
viewer device key.

An unknown, used, declined, cancelled or expired token gets **`410 Gone`** in every case, so the server
reveals nothing about which invites exist.

**Retrying.** If no answer arrives (the connection dropped), repeat the call with exactly the same body: a
repeated join request, approval or collection gets the same answer as the first. A different join request
or approval is refused, so an invite still works only once.

### `POST /v2/invites`: create (inviter, account device key)

Body: `{"token": "<T>"}`. The invite expires in 72 hours. `201 Created` with `{"expiresAt"}`; `409` if the account has 200 open invites or the
token is already in use. Only the device that created it can see and answer it.

### `POST /v2/invites/{token}/request`: ask to join (joiner, no key)

Body: the encrypted join request, up to 64 KiB. Works once: `202 Accepted`, and `202` again for the same
bytes; `410` for a different request, or once the inviter has answered.

### `GET /v2/invites/{token}`: check for a request (inviter)

`200 OK` with `{"state": "open" | "requested" | "approved", "expiresAt", "joinRequest": "<base64url>" | null}`.
`403` for another device, `410` if gone.

### `POST /v2/invites/{token}/approve`: approve (inviter)

Body: the encrypted welcome for the joiner, up to 64 KiB. `204 No Content`, and `204` again for the same
bytes; `409` if nobody has asked to join yet, or if a different welcome was already sent.

### `POST /v2/invites/{token}/decline` and `DELETE /v2/invites/{token}`: decline or cancel (inviter)

Both end the invite at once. `204 No Content`.

### `GET /v2/invites/{token}/response`: wait for the answer (joiner, no key)

`202 Accepted` with `{"state": "open" | "requested"}` while waiting; `200 OK` with the encrypted welcome as
`application/octet-stream`; `410` if declined, cancelled, expired or already confirmed. The welcome can be
collected again until the joiner confirms it, or for one hour after it was first collected.

### `DELETE /v2/invites/{token}/response`: confirm the welcome arrived (joiner, no key)

Send once the welcome is stored on the device. The invite is used and is deleted at once (R11.9c).
`204 No Content`; `409` if the invite hasn't been approved; `410` if it is already gone, which a repeated
confirmation can take as done.

---

## Web portal (R12.8)

Every server serves a small website for its accounts at `/account`, built into the server, so a server run
from this repository has one too. It is for looking things up and deleting data; it can't create accounts
(R12.2c) and can't read plans.

### Pages

| Address | Shows |
|---|---|
| `/account` | Signing in; once signed in, the account: username, sign-up date, the approval setting, devices, and the sign-in history of the last 30 days |
| `/account/teams` | Each team the account is in, from the server's own records only: members by username and role, how many viewers, the vendor accounts the team shares with, when the team's mailbox was last used, the space it takes, and the days of its team cloud backups. Couples' names, the wedding date and the plan are encrypted, so they never appear (R12.8b) |
| `/account/delete` | For a partner, deleting the team's data on the server, with its team cloud and backups; deleting the account ([Deleting](#deleting)) |
| `/privacy`, `/terms` | The server's privacy policy and terms of use |
| Every page | Links to the privacy policy, the terms of use, and the app on the App Store, Google Play and F-Droid |

Whoever runs a server sets the policy, terms and store links (`ROCKGEL_PRIVACY_FILE`, `ROCKGEL_TERMS_FILE`,
`ROCKGEL_APP_LINKS`); the repository has templates.

### Signing in

The sign-in page runs the password through the [same steps as the app](#keys-made-from-the-password) in the
browser, with the browser's own Web Crypto, and sends only the login key to `POST /account/session`. The
password never reaches the server. With the approval setting on, the page then shows a 6-digit code and waits
for a signed-in device to approve ([Approvals](#approvals)); **Use recovery code instead** signs in with the
recovery code, for someone with no signed-in device left (R12.5). Sign-ins count toward the same limits as
the app's and appear in the sign-in history as "web portal".

A signed-in browser holds a session cookie, `__Host-rockgel_session`: `Secure`, `HttpOnly`,
`SameSite=Strict`, ending after 30 minutes without use or 12 hours after sign-in. The server keeps only its
hash. It is the only cookie, and it isn't used for anything else.

### The portal's own calls

The pages call these with the session cookie. They are part of the portal, not of the API the apps use.

| Call | Does |
|---|---|
| `POST /account/session` | Body `{"username", "loginKey" or "recoveryLoginKey"}`. `201` with the cookie; `202` with `{"approval", "code", "expiresAt"}` when approval is on; `401` as for a device |
| `GET /account/session/{approval}` | `202` while waiting; `201` with the cookie once approved; `410` if declined or expired |
| `DELETE /account/session` | Signs the browser out |
| `GET /account/api/account` | As `GET /v2/account`, with no device marked current |
| `GET /account/api/teams` | `{"teams": [{"yourRole", "members": [{"username", "role"}], "viewers", "vendors", "lastUsed", "bytes", "cloudBackups": ["2027-04-16", ...]}], "vendorShares": [{"sharedBy", "lastUsed", "bytes"}]}` |
| `DELETE /account/api/devices/{id}` | Signs out a device |
| `DELETE /account/api/teams` | Deletes the team's data, with its team cloud and backups (partners only, else `403`) |
| `DELETE /account/api/account` | Deletes the account |

Each `DELETE` under `/account/api` takes `{"currentLoginKey"}` and answers `204`, `401` for a wrong password or
an ended session, `403` without the `Rockgel-Portal: 1` header, or `429` after 10 wrong passwords in an hour in
this session.

In `teams`, `vendors` lists the vendor accounts the team shares with, and is empty for anyone but the team's
partners and coordinator. A vendor mailbox belongs to a team when every one of its owners is a partner or the
coordinator there, and it is shown only to an account that is one of those owners. An account can be put in a
group without being asked, so sharing a group with someone doesn't show what they share elsewhere.

### Deleting

Each choice asks for the password again in the page, which sends the login key:

| Choice | Who | What happens |
|---|---|---|
| Delete the team's data | A partner | Deletes every `group` and `vendor` mailbox the account owns, with their messages, and the team cloud with its backups (R12.7e). Online sync stops for the whole team; every device keeps its plan ([sync-protocol.md](sync-protocol.md#when-a-teams-server-data-is-deleted)) |
| Delete my account | Anyone | `DELETE /v2/account`, at once |

### Security

The pages load nothing from any other host. Every portal answer (pages, assets and calls, errors included)
has these headers:

| Header | Value | Why |
|---|---|---|
| `Content-Security-Policy` | `default-src 'none'`; `script-src`, `style-src`, `connect-src` and `form-action` `'self'`; `img-src data:`; `base-uri` and `frame-ancestors` `'none'`; `require-trusted-types-for 'script'`; `trusted-types 'none'` | Nothing from other hosts, no framing, an icon only from the page itself (so browsers don't fetch `/favicon.ico`), and no script injected through `innerHTML`, `eval` and the like. `portal.js` builds pages with `createElement` and `textContent` only, so it needs no Trusted Types policy, and none may be made. Browsers without Trusted Types ignore the last two directives |
| `Cross-Origin-Opener-Policy` | `same-origin` | A page on another site that opens the portal gets no handle on its window |
| `Cross-Origin-Resource-Policy` | `same-origin` | Other sites can't load the portal's pages, script or answers |
| `Permissions-Policy` | `accelerometer`, `camera`, `geolocation`, `gyroscope`, `magnetometer`, `microphone`, `payment` and `usb` all `()` | Features the portal never uses are off |
| `Referrer-Policy` | `no-referrer` | Links never pass on the portal's address |
| `X-Content-Type-Options` | `nosniff` | Files are used only as the type they're sent as |
| `X-Robots-Tag` | `noindex` | Search engines don't list the pages |

Signing out and deleting the account also send `Clear-Site-Data: "cache", "storage"`, so the browser forgets
what it kept from the portal; the session cookie is removed by `Set-Cookie` as well, which works where that
header isn't known.

Every request that changes something needs the session cookie and a `Rockgel-Portal: 1` header, which a form
on another site can't add.

---

## Checks against SRS Table 4.7

`scripts/api-check.sh` (which runs the Go program `cmd/api-check`) sends each request in Table 4.7 to a running
server and checks the answers. It makes a few throwaway accounts and deletes them at the end; run it at most
once an hour from one address, since one row checks the limit of 5 new accounts an hour. The same cases run as
automated tests in `internal/server/api_test.go` and `internal/server/portal_test.go`.
