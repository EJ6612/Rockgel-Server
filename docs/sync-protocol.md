<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Rockgel sync protocol, version 1

How Rockgel phones share a wedding plan, through the server or directly over Wi-Fi (SRS R11.1–R11.6, R11.12,
R12). The server calls are in [cloud-api.md](cloud-api.md). Both apps must follow this document exactly;
anything they disagree on breaks sync between Android and iPhone.

**Design rules.** The server only stores and forwards opaque bytes (R11.8c). Everything is encrypted and
signed on the phones (R11.6a, R11.6e). Only phones can add someone to a group (R11.6g). Only primitives that
both javax.crypto (Android 9 and later) and CryptoKit provide are used.

## Sync methods (R11.1e, R12.1)

When a partner creates a group, they choose its **sync method**, which is fixed for the group's life:

| Method | `method` | Online sync (server) | Wi-Fi sync | Joining and removing | Ends |
|---|---|---|---|---|---|
| Server-first | `server` | Yes | Yes, as a backup | Through the server only, in person too (R12.1b) | 15 days after the wedding, or 45 if extended |
| Wi-Fi only | `wifi` | Never: no mailboxes, inboxes, server invites or online sync consent screen (R12.1a) | Yes | In person over Wi-Fi ([Joining over Wi-Fi](#joining-over-wi-fi)) | Never |

`method` is part of the group record, which every welcome and `snapshot` carries. No message can change it;
a phone ignores one that tries. To switch, a partner starts a new group of the other kind (R11.1e) and the
members join it again; the plan stays on every phone.

Everything else is the same for both methods: the keys, roles, roster, envelopes, messages and conflict rules
below. A Wi-Fi-only group still derives a mailbox id and key from `G` and `V`, because envelopes are signed and
encrypted over them, but never creates a mailbox on a server.

## Cryptography

| Purpose | Primitive |
|---|---|
| Symmetric encryption | AES-256-GCM, random 12-byte nonce, 16-byte tag |
| Key derivation | HKDF-SHA256 (RFC 5869); salt is 32 zero bytes unless stated |
| Signatures | ECDSA P-256 with SHA-256, signature DER-encoded |
| Key agreement | ECDH P-256 |
| Public key encoding | X.509 SubjectPublicKeyInfo, DER |
| Hashes | SHA-256 |
| Random | `SecureRandom` / `SecRandomCopyBytes` |

`HKDF(k, "label")` below means HKDF-SHA256 with input key `k`, the UTF-8 label as `info`, and 32 bytes of
output. Labels all start with `rockgel/` and are listed in full, so the apps can share test vectors.

### Sealing to one phone

Used for anything only one phone may read (a welcome, a new group secret):

```
seal(recipientPub, plaintext):
  e        = new ephemeral P-256 key pair
  shared   = ECDH(e.private, recipientPub)
  key      = HKDF-SHA256(ikm = shared, salt = e.publicDER || recipientPubDER, info = "rockgel/seal/v1")
  output   = 0x01 || len(e.publicDER) as 2 bytes, big-endian || e.publicDER || nonce || AES-GCM(key, nonce, plaintext)
```

### Envelopes

Every message on a mailbox is an envelope:

```
inner     = JSON { "type": ..., ... }                                  // the payload, see "Message types"
signed    = JSON { "from": <memberId>, "epoch": <n>,
                   "payload": base64url(inner bytes),
                   "sig": base64url(ECDSA(member signing key, "rockgel/msg/v1" || mailboxId || inner bytes)) }
body      = 0x01 || nonce || AES-GCM(mailboxKey, nonce, signed bytes, aad = "rockgel/v1" || mailboxId)
```

Signing the exact `inner` bytes avoids any need for both apps to produce identical JSON. `mailboxKey` is the
encryption key of the mailbox (below). Messages to a personal inbox use `seal` to the inbox owner instead of
`mailboxKey`.

A phone **drops** an envelope that fails to decrypt, whose signature doesn't verify against the roster's key
for `from`, whose `epoch` isn't the current one, or whose sender's role may not make that change (R11.6e).

## Keys

Each phone generates and keeps, in the Android Keystore or the iOS Keychain (a phone in a Wi-Fi-only group
needs only the member id and the two key pairs):

- a **member id**: 16 random bytes, identifying this phone in the group;
- a **signing key pair** (ECDSA P-256) and an **agreement key pair** (ECDH P-256);
- a **phone secret** `P`: 32 random bytes, which never leaves the phone;
- a **reader id** per mailbox it reads: 16 random bytes.

From its phone secret, each phone derives:

| Value | Derivation | Used for |
|---|---|---|
| **Phone key** | `HKDF(P, "rockgel/phone/access")` | Its access to the group mailbox and vendor mailboxes |
| Inbox id | `HKDF(P, "rockgel/inbox/mailbox")` | Its personal inbox |
| Inbox key | `HKDF(P, "rockgel/inbox/access")` | Owning its personal inbox |
| Inbox send key | `HKDF(P, "rockgel/inbox/send")` | Shared with the group so other members can send to the inbox |

**Every phone has its own access key**, so the server's limit of 60 requests a minute applies to each phone,
not to a whole group (R11.8d), and one phone's access can be taken away without touching anyone else's.
The phone key and the inbox key are separate, so that once a removed phone loses its group access, its phone
key opens nothing and the server forgets it.

Shared secrets, each 32 random bytes, only set a mailbox's address and encrypt what's in it. They give no
access to the server on their own:

| Secret | Held by | Mailbox id | Encryption key |
|---|---|---|---|
| Group secret `G` (per epoch) | Partners, Day-of Coordinator, viewers. Never vendors (R11.6b) | `HKDF(G, "rockgel/group/mailbox")` | `HKDF(G, "rockgel/group/encrypt")` |
| Vendor secret `V` (one per vendor account) | That vendor, partners, Day-of Coordinator (R11.6c) | `HKDF(V, "rockgel/vendor/mailbox")` | `HKDF(V, "rockgel/vendor/encrypt")` |

Messages to a personal inbox are sealed to the inbox owner's agreement key instead.

Who may use each mailbox, as server grants on phone keys (see the roles in [cloud-api.md](cloud-api.md#mailboxes)):

| Mailbox | `owner` | `writer` | `reader` | `sender` |
|---|---|---|---|---|
| Group | Each partner's phone | The coordinator's phone | Each viewer's phone | |
| Vendor | Each partner's and the coordinator's phone | | That vendor's phone | |
| Personal inbox | That phone's inbox key | | | The inbox send key |

So viewers and vendors can only read (R11.1d), and only partners can change who may use the group mailbox
(R11.1c). Every phone also drops changes signed by a viewer or vendor (R11.6e), in case a modified app tries.
A vendor's phone key on the group mailbox gets `403`.

## The roster

The roster is the group's list of members, kept on every partner, coordinator and viewer phone. Each entry
has: member id, role (`partner`, `coordinator`, `viewer`, `vendor`), the name the member shares (R11.5a),
signing and agreement public keys, `SHA-256` of its phone key, inbox id and inbox send key (not for vendors,
and not in Wi-Fi-only groups), and for vendors the id of the linked vendor in Vendors (R11.3a), if any.

A vendor's phone has no roster. Its welcome, and every `vendor-view`, carries the member ids, names and
signing public keys of the partners and the coordinator, which is all it needs to check who signed what it
receives and who it may sync with over Wi-Fi.

Roster changes are `roster` messages on the group mailbox. A phone applies one only if its signer may make it
(R11.1c):

| Change | Partner | Coordinator |
|---|---|---|
| Add, remove or change the role of a partner, coordinator or viewer | ✓ | |
| Add, link, unlink or remove a vendor account | ✓ | ✓ |
| Change own name | ✓ (own entry) | ✓ (own entry) |

Viewers and vendors can't send, so their names come only from their join requests.

The limits of R11.1b (at most two partners, one coordinator, one vendor account per vendor) count the roster
**and every open invite**, so a role that is full, or has an invite waiting, can't be invited again:

- Before creating an invite, the inviting phone checks the limits, then sends an `invite` message with
  `"state": "open"`, the role, for a vendor the vendor's id in Vendors, the expiry, and an invite id
  `HKDF(S, "rockgel/invite/id")` (not the token, which would let other members send join requests). Every
  phone counts open invites until their expiry. The Sharing screen lists them with their role and expiry
  (R11.2b).
- When the invite is used, declined, cancelled or expires, the inviting phone sends an `invite` message with
  `"state": "closed"` and the same id. A phone also stops counting an invite once it expires, whatever it
  has heard.
- Before approving, the inviting phone syncs and checks the limits again, leaving out its own invite. If the
  role filled up meanwhile, it declines.
- Every phone checks the limits again when applying a roster change that adds a member. If two members were
  approved at once for one place, the addition with the larger stamp loses: phones leave it out of the
  roster, and the partner or coordinator who signed it removes that member ([Removing a
  member](#removing-a-member-r116f)).

## Message types

| `type` | On | Carries |
|---|---|---|
| `changes` | Group mailbox | A batch of item changes |
| `roster` | Group mailbox | A roster change |
| `snapshot` | Group mailbox or an inbox | The whole plan and roster, in parts if over 4 MiB |
| `rekey` | Each remaining member's inbox | A new group secret and epoch (see Removing a member) |
| `vendor-view` | A vendor mailbox | Everything that vendor may see (R11.3b, R11.3c) |
| `vendor-rekey` | A vendor mailbox | A new vendor secret, sealed to the vendor's agreement key |
| `sync-extend` | Group mailbox | A partner's choice to keep syncing 30 more days (see Sync ends after the wedding) |
| `invite` | Group mailbox | An invite opened or closed, so it counts toward the role limits (see The roster) |
| `rekey-bundle` | The new group mailbox | Every remaining member's sealed `rekey`, for passing on over Wi-Fi (see Removing a member) |

In a Wi-Fi-only group, "on the group mailbox" means sent over Wi-Fi, encrypted and signed exactly as if it
were on the group mailbox ([Wi-Fi sync](#wi-fi-sync-r12)).

### Changes and conflicts

Online sync carries events, categories, vendors, checklists, checklist items, links between them, and the
wedding date; not the theme or backup settings (R11.4e). Each change is either `upsert` with the item's id,
type and complete fields, or `delete` with its id and type. A link between two items is an item of its own,
so linking never conflicts with editing either item.

Every change carries a **hybrid logical clock** stamp `[wallMillis, counter, memberId]`, compared in that
order. When two members change the same item, the change with the larger stamp wins, whichever arrives first
("the most recent change is kept", R11.4e). Deletions are kept as tombstones for 12 months so a late
`upsert` can't bring an item back.

Each phone keeps an outbox. Changes made offline wait there and are sent at the next sync (R11.4d).

### A sync

When the app opens, when the user taps Sync now, and about every 15 minutes in the background (R11.4b):

1. Send everything in the outbox to the group mailbox.
2. Fetch messages after the last sequence number seen, until `more` is false.
3. Decrypt, verify and apply each one, in order, skipping any already applied: one that arrived over Wi-Fi
   first has the same bytes, so the same id ([The log](#the-log)).
4. Acknowledge up to the last one applied, with this phone's reader id.
5. On a partner's or the coordinator's phone, send on the envelopes this phone received over Wi-Fi in the
   last 30 days that it has not yet seen on the group mailbox, exactly as received (R12.4c). Viewers can't
   send, but the author's own phone sends its changes from its outbox anyway.
6. If the sync changed anything a vendor sees, and this phone is a partner's or the coordinator's, send each
   affected vendor a fresh `vendor-view`.

Every phone reads every change from the same mailbox, so changes reach all partners, the coordinator and
viewers even if they never sync at the same time (R11.4e). There is no push service (R11.4c).

### What a vendor receives

A `vendor-view` is the complete set of what that vendor may see, replacing the previous one: the couple's
names, the wedding date, the coordinator's name, and, if linked, the events linked to their vendor (title,
date, start and end times, location) and the checklists linked to them that are marked "Share with vendor"
(R11.3b). An unlinked vendor account gets only the names and the date (R11.3c). Notes, other events, other
vendors and other checklists never go into it, so they never reach the vendor's phone (R11.6c). The vendor
keeps the view with the largest stamp.

## Creating a group

A partner turns on sharing and chooses the sync method (R11.1e); for `server`, the app first shows the consent
screen naming the server (R13.5, R11.11c). Their phone makes `G` (epoch 1) and a roster with itself as the
only partner. For `server` it also creates the group mailbox and its own inbox with its phone key and inbox
key. For `wifi` it contacts nothing.

## Joining

This section is joining a **server-first** group, in person or from afar: both go through the server
(R11.2e, R12.1b). For Wi-Fi-only groups, see [Joining over Wi-Fi](#joining-over-wi-fi).

### The invite

1. The inviter's phone picks the role, checks the limits (counting open invites, see The roster), makes a
   fresh 32-byte secret `S`, and sends an `invite` message saying it is open.
2. It derives `T = HKDF(S, "rockgel/invite/token")` and `Kinv = HKDF(S, "rockgel/invite/key")`, and calls
   `POST /v1/invites` with `T`, using its own phone key. Only that phone can see the request and answer it.
   A partner can invite anyone. The coordinator can invite vendors only (R11.1c); the server enforces this
   too, because only partners own the group mailbox and can give a new phone access to it.
3. The invite link is an ordinary https address on the group's server (R11.2b):

   ```
   https://<server>/join#v1.<S, base64url, 43 characters>
   ```

   where `<server>` is the server's address as the group uses it (host, and path if any, without a final
   `/`). The QR code holds the same link. The server address travels in the invite, so joiners never type it
   (R11.11d). The inviter sends the link however they like (R11.2b), or the joiner scans the QR code on the
   inviter's screen (R11.2a). Everything after `#` is a URL fragment, which browsers and apps never send to a
   server, so the server never sees `S` (R11.6d).

   Opened in a browser, the link loads the server's invite page ([cloud-api.md](cloud-api.md#invite-page)),
   which offers to open the app with `rockgel://join/v1?server=<server, percent-encoded>&s=<S>` and says
   where to get the app (R11.2c, R11.8f). The apps accept the invite in any of these forms: the https link
   (scanned, pasted into "Join a wedding", or shared to the app), or the `rockgel://` link from the page.
   From the https link, the app takes the server address as everything before `/join`. The app registers no
   universal links or App Links (R11.8f).

### The request

4. The joiner opens the link, from "Join a wedding" during setup (R2.1, R11.2c) or from the Sharing screen.
   The app shows the consent screen naming the server (R13.5, R11.11c) before connecting.
5. The joiner's phone creates its personal inbox: `PUT /v1/mailboxes/{inbox id}` with its inbox key, then
   grants its inbox send key the `sender` role. (A vendor's phone skips this.)
6. It sends `POST /v1/invites/{T}/request` with
   `0x01 || nonce || AES-GCM(Kinv, nonce, JSON {name, memberId, signingPub, agreementPub, phoneKeyHash, inboxId, inboxSendKey})`,
   where `phoneKeyHash` is `SHA-256` of its phone key. The phone key itself never leaves the phone.

### The code

7. Both phones compute the 6-digit code from `S` and the exact request bytes:
   `code = (first 4 bytes of HMAC-SHA256(key = HKDF(S, "rockgel/invite/code"), msg = request bytes), as an unsigned
   big-endian integer) mod 1000000`, shown with leading zeros. The inviter sees a join request with the name and
   role (R11.2d) and compares the code with the joiner by phone or video call.

   Someone who has only a leaked link can send a request, but the real invitee won't see their code, so the
   inviter declines. The real invitee's own request then gets `410`, which also tells them to ask again.

### The answer

8. **Declined:** `POST /v1/invites/{T}/decline`. The joiner's next check gets `410`, and nothing was shared.
9. **Approved:** first the inviter's phone gives the joiner's phone key access, using `phoneKeyHash`:
   - a partner: `owner` of the group mailbox and of every vendor mailbox;
   - the coordinator: `writer` on the group mailbox, and `owner` of every vendor mailbox;
   - a viewer: `reader` on the group mailbox;
   - a vendor account: the inviter creates that vendor's mailbox, grants every partner's and the
     coordinator's phone key `owner` of it, and grants the vendor's phone key `reader`.

   Then it calls `POST /v1/invites/{T}/approve` with `seal(joiner agreementPub, welcome)`, where the welcome
   holds the role, the group record (with `method`), the server address, and either `G`, the epoch and the
   roster (partner, coordinator, viewer), or the new `V` with the couple's names, the wedding date, and the
   partners' and coordinator's ids, names and signing keys (vendor).
10. The inviter sends a `roster` message adding the member. For a vendor, it sends a first `vendor-view`. For
    anyone else, it sends a `snapshot` to the joiner's inbox so they don't have to wait for history.
11. The joiner collects the welcome with `GET /v1/invites/{T}/response` and stores it, then confirms with
    `DELETE /v1/invites/{T}/response`, which deletes the invite. It registers a reader id on its mailbox
    and syncs.

When the invite is used, declined, cancelled or expires, the inviting phone sends an `invite` message saying it
is closed.

If a call in steps 6–11 gets no answer, the phone repeats it with exactly the same bytes, which is safe
([cloud-api.md](cloud-api.md#invites), "Retrying"): it keeps the request and the sealed welcome until the invite is done. A
`410` on a repeated confirmation means the first one arrived.

## Removing a member (R11.6f)

A partner can remove anyone; the coordinator can remove vendor accounts only.

**A partner, coordinator or viewer** has the group secret, so the group moves:

1. The remover makes a new `G'` with the next epoch, and creates the new group mailbox with its phone key.
2. It grants each remaining member's phone key its role on the new mailbox (the hashes are in the roster).
3. If the removed member was a partner or the coordinator, it removes their phone key's grant from every
   vendor mailbox.
4. To each remaining partner, coordinator and viewer's inbox, it sends a `rekey` message holding `G'`, the
   epoch and the new roster, sealed to that phone's agreement key and signed by the remover.
5. It sends a `snapshot` to the new group mailbox, and a `rekey-bundle` holding every one of those sealed
   `rekey` messages with its recipient's member id. Every member who moves to the new epoch keeps the bundle
   for 30 days, so a member who missed their `rekey` while away from the server can get it over Wi-Fi from
   any other member (R12.5c, [Passing on a new group secret](#passing-on-a-new-group-secret)).
6. It deletes the old group mailbox. The removed phone's key now opens nothing, so the server forgets it: the
   removed phone gets `401` and no new changes. Invites that phone had open end too. Everyone else keeps their
   own phone key.

A phone receiving `rekey` switches to the new mailbox, registers a new reader id there, resends any changes it
sent in the last 30 days with stamps after the snapshot's (harmless duplicates under last-writer-wins), and
rotates its own inbox send key, publishing the new one in a `roster` change.

In a **Wi-Fi-only group** (R12.5b) the steps are the same without the server: the remover makes `G'`, the
next epoch, the new roster, the sealed `rekey` messages and the `rekey-bundle`, and moves to the new epoch at
once. There is no mailbox to create, grant or delete, and no inbox: each remaining member gets their `rekey`
at their next Wi-Fi sync with a phone that has the bundle, and the removed phone fails the membership check
from then on.

**A vendor account** never had the group secret. The remover deletes that vendor's mailbox; the vendor's phone
key then opens nothing and is forgotten. In a Wi-Fi-only group, phones simply drop that vendor's `V` and stop
looking for it.

**Unlinking a vendor** (R11.3a) leaves the vendor account in the group. The unlinking phone sends a final
`vendor-view` with just the names and date, then a `vendor-rekey` with a new `V'`, sealed to the vendor's
agreement key. It creates the new vendor mailbox with the same grants (partners and coordinator `owner`, the
vendor's phone key `reader`), and deletes the old one 30 days later, or sooner once the vendor phone has moved. Until the vendor is linked again, its views hold only the names and date.
In a Wi-Fi-only group there is no mailbox: the final view and the `vendor-rekey` reach the vendor at its next
Wi-Fi sync with a partner's or the coordinator's phone.

## Leaving

A partner or coordinator who leaves sends a `roster` message saying so, then deletes the group's keys; the
next partner's phone to sync removes them as above. A viewer can't send, so a viewer who leaves just deletes
the keys, and a partner removes them from the Sharing screen. A vendor leaving deletes the wedding's keys from
their phone (R11.3e). A vendor can't send, so partners see "Linked" until they unlink or remove the account.

## Sync ends after the wedding

This applies to **server-first** groups only. A Wi-Fi-only group has no end date and no reminders: its
members can sync over Wi-Fi for as long as they stay in the group (R12.4e).

Online sync is for planning and running the wedding, so it stops on its own afterwards. Every phone in the
group, including viewers' and vendors', stops syncing at the end of the 15th day after the wedding date, in
the phone's local time. For a wedding on Saturday 17 April 2027, the last day of syncing is Sunday 2 May.
Every phone has the wedding date (it is synced, R11.4e; vendors get it in their view, R11.3b), so all of them
work out the same end date without asking the server. The server never knows the wedding date.

### Reminders

Partners' and the coordinator's phones remind their users with a notification when 14, 7, 3, 1 and 0 days of
syncing are left: on the 1st, 8th, 12th, 14th and 15th days after the wedding. The first, the day after the
wedding, says "14 days left"; the last says syncing stops at the end of the day. The notifications are
scheduled on the phone, like reminders (R9), not pushed by the server (R11.4c). A phone shows them only while online sync is
on there. Viewers and vendors get no reminders; their phones simply stop syncing on the same day.

The reminder says when syncing stops and, on partners' phones, offers **Keep syncing 30 more days**. The same
choice is on the Sharing screen until syncing stops.

### Keeping sync on for 30 more days

Only a partner can extend sync. Their phone sends a signed `sync-extend` message on the group mailbox; every
phone applies it only if a partner signed it (R11.6e). The end date moves 30 days later, to the end of the 45th
day after the wedding, and the reminders start again for the new date, when 14, 7, 3, 1 and 0 days are left.
Sync can be extended once. If the wedding date changes, the end date moves with it, extended or not.

### When syncing stops

On the last day, each phone makes a final sync, then turns online sync off for this wedding. Wi-Fi sync in the
group stops at the same moment (R11.4f, R12.4e): the app no longer offers Sync over Wi-Fi for it, and the
phone stops announcing or looking for the group's tags. The plan stays on
every phone, read-only for viewers and vendors as before; nothing is deleted from the phones. Changes made
after that are not shared.

The partners' phones then delete the group mailbox and the vendor mailboxes from the server, and every phone
deletes its own inbox. Keys left with no mailbox are then forgotten by the server, so nothing about the group
remains there. A phone that was offline and syncs later gets `401` or `404` and stops quietly. Anything a phone
could not delete is removed by the server after 6 months without use (R11.9d).

Cloud backup is separate and is not affected: backups continue as the user set them (R11.7).

To share again after syncing has stopped, a partner turns sharing on again, which starts a new group; the
others join it as before.

## Turning sync off

Turning online sync off stops all syncing on that phone, online and over Wi-Fi; the keys are kept so it can be
turned back on. A partner who turns sharing off for the whole group removes every other member and deletes the
group and vendor mailboxes (in a Wi-Fi-only group, there are none to delete).

## Wi-Fi sync (R12)

Members whose phones are on the same Wi-Fi network can sync directly, with no internet and no server. In a
Wi-Fi-only group this is the only way to sync; in a server-first group it is a backup for when the server
can't be reached (R12.3b), such as at a venue with no signal. The discovery and connection steps are adapted
from Rockgel's earlier partner-only Wi-Fi sync, now for every role.

### Permission

On Android 17 and later the app holds `ACCESS_LOCAL_NETWORK`, and on iOS it declares
`NSLocalNetworkUsageDescription` and `NSBonjourServices` = `_rockgel-sync._tcp`. Each app asks for local
network access before the first Wi-Fi join or sync (R12.1d).

### Wi-Fi keys and tags

```
groupWifi   = HKDF(G, "rockgel/wifi/group")              // per epoch, partners, coordinator, viewers
vendorWifi  = HKDF(V, "rockgel/wifi/vendor")             // per vendor secret, that vendor and partners/coordinator
joinWifi    = HKDF(S, "rockgel/wifi/join")               // per invite, Wi-Fi-only groups
tag(k, h)   = hex(first 8 bytes of HMAC-SHA256(k, "rockgel/wifi/tag" || h))   // 16 hex characters
```

`h` is the number of whole hours since 1970-01-01 UTC, as an 8-byte big-endian integer, so tags change every
hour and others on the network can't follow a phone by its tag (R12.6c).

While syncing, a phone **announces** one tag: a partner's, coordinator's or viewer's phone announces
`tag(groupWifi)` for its current epoch, and a vendor's phone `tag(vendorWifi)` for its current `V`. It
**looks for**, allowing the previous and next hour for clock differences:

- the group's tag for the current epoch, and for the previous epoch for 30 days after a rekey, so it finds
  members who missed it (partners, coordinator and viewers);
- each vendor's tag, current and, for 30 days after a `vendor-rekey`, previous (partners and coordinator
  only, R12.4d).

A vendor's phone can't compute the group's tag, so it looks for nothing: it announces its own tag and waits
for a partner's or the coordinator's phone to find it and connect.

### Finding each other

Each phone listens on a free TCP port and registers a DNS-SD service (RFC 6763) of type
`_rockgel-sync._tcp`, named `Rockgel-<i>`, with TXT attributes `t` (the tag it announces) and `i` (a random
value that changes each time the app opens, so a phone can skip its own service). A phone connects to every
service whose `t` it is looking for and whose `i` isn't its own, up to 8 at once, retrying every 2 seconds a
device that doesn't answer. Found services are resolved one at a time, because older Android versions fail
a lookup started while another is running, and an IPv4 address is preferred.

A phone announces and looks only after its user taps **Sync over Wi-Fi** (R12.3a), and only for up to 60
seconds. It syncs once with each member it finds that is also syncing, then stops (R12.3c). Wi-Fi sync never
starts on its own, and a phone announces nothing at any other time. If two phones connect to each other at
once, the one with the larger `i` closes its outgoing connection.

### Connection

The connection is encrypted with fresh keys every time (R12.6a). `k` is the key for the tag that was matched:
`groupWifi`, `vendorWifi` or `joinWifi`.

1. The client (the phone that connected) sends `"RGW1"` (ASCII), a random 16-byte `clientNonce`, then its
   ephemeral P-256 public key `clientKey` as a block (2-byte big-endian length, then the bytes; at most 256).
2. The server replies with `"RGW1"`, a random 16-byte `serverNonce`, and its ephemeral `serverKey`.
3. Both compute:

   ```
   transcript = SHA-256(t || clientNonce || serverNonce || clientKey || serverKey)   // t: the server's announced tag, ASCII
   shared     = ECDH(own ephemeral private key, other ephemeral public key)
   c2s, s2c   = HKDF-SHA256(ikm = k || shared, salt = transcript,
                            info = "rockgel/wifi/c2s" | "rockgel/wifi/s2c", 32)
   ```

   Mixing in a fresh ECDH secret gives forward secrecy; mixing in `k` means only a phone with the group's,
   the vendor's or the invite's secret can complete the connection.
4. From here on every message is a frame:
   `length (4 bytes, big-endian) || AES-256-GCM(key, nonce, plaintext, aad = "RGW1")`. `length` covers the
   ciphertext and tag and is at most 32 MiB. `nonce` is four zero bytes then a 64-bit big-endian counter from
   0, one counter per direction. A frame that fails to decrypt closes the connection. Frame plaintexts are
   UTF-8 JSON objects with a `type`; unknown fields are ignored.

**Until the other phone proves it is a member**, anyone on the network could be on the other end (R12.6b,
R12.6d):

- A phone handles at most one incoming connection from each device (IP address) at once, and at most as many
  in all as there are phones it may sync with (a vendor's phone: the partners and the coordinator); more are
  closed at once.
- Each read waits at most 5 seconds (30 once the other phone is proven; 2 minutes while joining).
- The first frame may be at most 4 KiB, checked before any memory is set aside.
- A device that answers but fails a check is not tried again during that sync. A stranger's failed attempt
  doesn't change the status shown to the user.

### Proving membership

The client speaks first, so the two phones never wait for each other:

```
hello = { "type": "hello", "protocol": 1, "memberId", "epoch", "name", "role",
          "lastSeen": <largest stamp applied from the group, or null>,
          "sig": base64url(ECDSA(signing key, "rockgel/wifi/hello/v1" || transcript)) }
```

The receiver checks that `memberId` is in its **current** roster (a vendor's phone: one of the partners or the
coordinator it knows), that `sig` verifies with that member's signing key, and that the role matches. Signing
the transcript ties the proof to this connection, so it can't be replayed. Only then does the server send
its own `hello`, which the client checks the same way. A phone that fails is closed and not tried again in
this sync (R12.6b): a removed member still holds the old `G`, but is no longer in the roster.

Each `hello` also updates the sender's name in the roster and the Sharing screen, as in R11.5 (R12.5a). A
`protocol` the phone doesn't know is reported as "Update Rockgel on both phones" once the other phone is
proven.

If one phone's `epoch` is behind the other's, the connection is used only to pass on a new group secret
(below), then closed; the behind phone looks again with its new tag for the rest of its 60 seconds.

### The log

Wi-Fi sync carries the **same envelopes** as the group mailbox, byte for byte (R12.4b): each one keeps its
author's signature however many phones it passes through, so every phone checks the author and their role
(R11.6e) exactly as for one from the server.

Every partner, coordinator and viewer phone keeps a **log** of the group envelopes of the current epoch from
the last 30 days: those it made and those it received, over Wi-Fi or from the mailbox. An envelope's **id** is
`SHA-256(body)`. A phone applies each id once, whichever way it came (R12.4c); the hybrid logical clock stamps
give the same result in any order.

### Syncing with a member

After both `hello`s:

1. The client sends `{"type": "have", "ids": [<first 16 bytes of each id in its log, base64url>]}`.
2. The server answers with its own `have`, then `{"type": "envelopes", "bodies": [...]}` holding every
   envelope in its log that the client lacks, in the order it applied them, in frames of at most 32 MiB.
3. The client sends the envelopes the server lacks the same way, then `{"type": "done"}`; the server answers
   `done`.
4. If the other phone's `lastSeen` is older than 30 days (or null), a partner's or the coordinator's phone
   also sends a fresh `snapshot`, signed by itself, before the envelopes.

Each phone applies what it received exactly as in A sync, step 3, adding it to its log. A phone that received
envelopes over Wi-Fi in a server-first group sends them on at its next online sync if it is a partner's or the
coordinator's (A sync, step 5). Viewers relay over Wi-Fi like anyone else, but can't send online.

The `snapshot`, `roster`, `sync-extend`, `invite` and `rekey-bundle` messages travel the same way, so a
Wi-Fi-only group has the same roster, limits and open invites as a server-first one.

### Syncing with a vendor (R12.4d)

A vendor's phone syncs over Wi-Fi only with a partner's or the coordinator's phone, which finds it by the
vendor's tag. After both `hello`s, the partner's or coordinator's phone sends the latest `vendor-view` it has
for that vendor, and any `vendor-rekey`, as `envelopes` (the same bytes as on the vendor mailbox), then
`done`. The vendor's phone sends nothing but its `hello` and `done`. It keeps the view with the largest
stamp, so views from different partners never go backwards. Nothing else, and never `G`, reaches the
vendor's phone (R11.6b, R11.6c).

Partners' and the coordinator's phones keep the latest view they made for each vendor, and make a new one
whenever a change, from any source, affects what that vendor sees.

### Passing on a new group secret

When the two phones' epochs differ (a member missed a removal), the phone on the newer epoch finds the other
by the previous epoch's tag and connects with the previous epoch's `groupWifi`. It checks the other's `hello`
against the **new** roster, which the behind phone's member is still in, and sends
`{"type": "rekey", "sealed": <that member's sealed rekey from the rekey-bundle>}`. The behind phone opens
it, checks the remover's signature against its roster and their right to remove (R11.1c), and moves to the
new epoch as after a `rekey` from its inbox. The rekey is sealed to the member's own agreement key, so no
other phone can read it (R12.5b, R12.5c). A removed member's phone fails the check and gets nothing.

Vendors get a new `V` the same way, from the `vendor-rekey` in their Wi-Fi sync with a partner's or the
coordinator's phone.

### Joining over Wi-Fi

Only in a **Wi-Fi-only** group (R12.2). In a server-first group, joining always goes through the server, even
in person (R12.1b).

1. The inviter's phone picks the role, checks the limits (counting open invites), makes `S`, records an
   `invite` message saying it is open, and shows the QR code `rockgel://join/v1?s=<S, base64url>`. With no
   `server`, the link means a Wi-Fi join. The invite lasts while the inviter keeps the screen open.
2. The inviter's phone announces `tag(joinWifi)`. The joiner scans the code (R11.2a), the app asks for local
   network access, and the phone looks for that tag and connects. There is no consent screen, because no
   server is used.
3. The joiner sends `{"type": "join", "request": <bytes>}`, where the request is encrypted with `Kinv` exactly
   as in [The request](#the-request), step 6, without `phoneKeyHash`, `inboxId` or `inboxSendKey`.
4. Both phones show the 6-digit code of [The code](#the-code) and both users must confirm that it matches.
   Each phone sends `{"type": "confirm"}` once its user does, or `{"type": "reject"}`. A reject, or no answer
   from either user within 2 minutes, cancels joining with nothing saved (R12.2b).
5. Once both have confirmed, the inviter sends `{"type": "welcome", "sealed": seal(joiner agreementPub,
   welcome)}`, with the same contents as for a server-first group but no server address and `method` set to
   `wifi`, plus a `snapshot` for a partner, coordinator or viewer, or the first `vendor-view` for a vendor
   (R12.2d).
6. Joining finishes only once both phones have saved it (R12.2c): the joiner stores the welcome as pending and
   sends `{"type": "saved"}`; the inviter then adds the member to the roster (a `roster` message), records the
   invite as closed, and sends `{"type": "done"}`; the joiner then makes the welcome final. If the connection
   drops in between, the joiner reconnects for the rest of the 2 minutes and repeats `saved`, which the inviter
   answers with `done` again. A joiner that never gets `done` discards the welcome and says joining didn't
   finish; if the inviter had already added them, a partner removes the entry from the Sharing screen.

The roles, the limits and who may invite are the same as in a server-first group (R11.1, R12.2c).

### Removing and leaving over Wi-Fi

Removing a member, unlinking a vendor and leaving work as in [Removing a member](#removing-a-member-r116f) and
[Leaving](#leaving), with the messages spread over Wi-Fi instead of the server (R12.5b). In a server-first
group, removing a member always goes through the server (R12.1b), so a phone that can't reach the server
says so instead.

### When Wi-Fi sync stops

In a server-first group, Wi-Fi sync stops when online sync stops (R12.4e, [Sync ends after the
wedding](#sync-ends-after-the-wedding)); changes made after that are not shared. A Wi-Fi-only group has no end
date.

## Versioning

The first byte of every encrypted value is a format version (`0x01`). Wi-Fi connections start with `RGW1`
and carry `protocol` in their `hello`. A phone that receives a version it
doesn't know shows "Update Rockgel to keep syncing" and ignores the message.
