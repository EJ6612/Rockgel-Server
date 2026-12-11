<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Rockgel sync protocol, version 1

How Rockgel phones share a wedding plan through the server (SRS R11.1–R11.6, R11.12). The server calls are in
[cloud-api.md](cloud-api.md). Both apps must follow this document exactly; anything they disagree on breaks
sync between Android and iPhone.

**Design rules.** The server only stores and forwards opaque bytes (R11.8c). Everything is encrypted and
signed on the phones (R11.6a, R11.6e). Only phones can add someone to a group (R11.6g). Only primitives that
both javax.crypto (Android 9 and later) and CryptoKit provide are used.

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

Each phone generates and keeps, in the Android Keystore or the iOS Keychain:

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
signing and agreement public keys, `SHA-256` of its phone key, inbox id and inbox send key (not for vendors),
and for vendors the id of the linked vendor in Vendors (R11.3a), if any.

Roster changes are `roster` messages on the group mailbox. A phone applies one only if its signer may make it
(R11.1c):

| Change | Partner | Coordinator |
|---|---|---|
| Add, remove or change the role of a partner, coordinator or viewer | ✓ | |
| Add, link, unlink or remove a vendor account | ✓ | ✓ |
| Change own name | ✓ (own entry) | ✓ (own entry) |

Viewers and vendors can't send, so their names come only from their join requests.

The limits of R11.1b (at most two partners, one coordinator, one vendor account per vendor) are checked on
the inviting phone before an invite is created, and again by every phone when applying a roster change.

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
3. Decrypt, verify and apply each one, in order.
4. Acknowledge up to the last one applied, with this phone's reader id.
5. If the sync changed anything a vendor sees, and this phone is a partner's or the coordinator's, send each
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

## Joining

### The invite

1. The inviter's phone picks the role, checks the limits, and makes a fresh secret `S`.
2. It derives `T = HKDF(S, "rockgel/invite/token")` and `Kinv = HKDF(S, "rockgel/invite/key")`, and calls
   `POST /v1/invites` with `T`, using its own phone key. Only that phone can see the request and answer it.
   A partner can invite anyone. The coordinator can invite vendors only (R11.1c); the server enforces this
   too, because only partners own the group mailbox and can give a new phone access to it.
3. The link and QR code are `rockgel://join/v1?server=<server URL, percent-encoded>&s=<S, base64url>`. The
   server address travels in the invite, so joiners never type it (R11.11d). The inviter sends it however
   they like (R11.2b), or the joiner scans the QR code on the inviter's screen (R11.2a).

### The request

4. The joiner opens the link, from "Join a wedding" during setup (R2.1, R11.2c) or from the Sharing screen.
   The app shows the consent screen naming the server (R12.5, R11.11c) before connecting.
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
   holds the role, the server address, and either `G`, the epoch and the roster (partner, coordinator, viewer),
   or the new `V` with the couple's names and wedding date (vendor).
10. The inviter sends a `roster` message adding the member. For a vendor, it sends a first `vendor-view`. For
    anyone else, it sends a `snapshot` to the joiner's inbox so they don't have to wait for history.
11. The joiner collects the welcome with `GET /v1/invites/{T}/response` and stores it, then confirms with
    `DELETE /v1/invites/{T}/response`, which deletes the invite. It registers a reader id on its mailbox
    and syncs.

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
5. It sends a `snapshot` to the new group mailbox.
6. It deletes the old group mailbox. The removed phone's key now opens nothing, so the server forgets it: the
   removed phone gets `401` and no new changes. Invites that phone had open end too. Everyone else keeps their
   own phone key.

A phone receiving `rekey` switches to the new mailbox, registers a new reader id there, resends any changes it
sent in the last 30 days with stamps after the snapshot's (harmless duplicates under last-writer-wins), and
rotates its own inbox send key, publishing the new one in a `roster` change.

**A vendor account** never had the group secret. The remover deletes that vendor's mailbox; the vendor's phone
key then opens nothing and is forgotten.

**Unlinking a vendor** (R11.3a) leaves the vendor account in the group. The unlinking phone sends a final
`vendor-view` with just the names and date, then a `vendor-rekey` with a new `V'`, sealed to the vendor's
agreement key. It creates the new vendor mailbox with the same grants (partners and coordinator `owner`, the
vendor's phone key `reader`), and deletes the old one 30 days later, or sooner once the vendor phone has moved. Until the vendor is linked again, its views hold only the names and date.

## Leaving

A partner or coordinator who leaves sends a `roster` message saying so, then deletes the group's keys; the
next partner's phone to sync removes them as above. A viewer can't send, so a viewer who leaves just deletes
the keys, and a partner removes them from the Sharing screen. A vendor leaving deletes the wedding's keys from
their phone (R11.3e). A vendor can't send, so partners see "Linked" until they unlink or remove the account.

## Sync ends after the wedding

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

On the last day, each phone makes a final sync, then turns online sync off for this wedding. The plan stays on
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

Turning online sync off stops all syncing on that phone; the keys are kept so it can be turned back on. A
partner who turns sharing off for the whole group removes every other member and deletes the group and vendor
mailboxes.

## Versioning

The first byte of every encrypted value is a format version (`0x01`). A phone that receives a version it
doesn't know shows "Update Rockgel to keep syncing" and ignores the message.
