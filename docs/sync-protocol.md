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
- a **personal inbox secret** `P`: 32 random bytes;
- a **reader id** per mailbox it reads: 16 random bytes.

Shared secrets, each 32 random bytes:

| Secret | Held by | Gives |
|---|---|---|
| Group secret `G` (per epoch) | Partners, Day-of Coordinator, viewers. Never vendors (R11.6b) | Reading the group mailbox |
| Admin secret `A` (per epoch) | Partners and the Day-of Coordinator only | Writing to and managing the group and vendor mailboxes |
| Vendor secret `V` (one per vendor account) | That vendor, partners, Day-of Coordinator (R11.6c) | That vendor's mailbox |
| Inbox secret `P` | Its phone only | That phone's personal inbox |

From each secret:

| Value | Group | Vendor | Inbox |
|---|---|---|---|
| Mailbox id | `HKDF(G, "rockgel/group/mailbox")` | `HKDF(V, "rockgel/vendor/mailbox")` | `HKDF(P, "rockgel/inbox/mailbox")` |
| Access key | `HKDF(G, "rockgel/group/access")`: reader | `HKDF(V, "rockgel/vendor/access")`: reader | `HKDF(P, "rockgel/inbox/access")`: owner |
| Encryption key | `HKDF(G, "rockgel/group/encrypt")` | `HKDF(V, "rockgel/vendor/encrypt")` | (sealed instead) |
| Send key | | | `HKDF(P, "rockgel/inbox/send")`: sender |

The **admin key** is `HKDF(A, "rockgel/admin/access")`. It owns the group mailbox and every vendor mailbox.

Who may use each mailbox, as server grants:

- **Group mailbox:** owner is the admin key (partners and the coordinator send and manage); reader is the
  group access key (viewers can only read, matching R11.1d). Even so, every phone also drops changes signed by
  a viewer or vendor (R11.6e), in case a modified app tries.
- **Vendor mailbox:** owner is the admin key; reader is the vendor access key (the vendor only reads). A
  vendor's key on the group mailbox gets `403`.
- **Personal inbox:** owner is the phone's inbox access key; sender is its inbox send key, which is shared
  with the group in the roster so any member can send it a sealed message.

## The roster

The roster is the group's list of members, kept on every partner, coordinator and viewer phone. Each entry
has: member id, role (`partner`, `coordinator`, `viewer`, `vendor`), the name the member shares (R11.5a),
signing and agreement public keys, inbox id and inbox send key (not for vendors), and for vendors the id of
the linked vendor in Vendors (R11.3a), if any.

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
   `POST /v1/invites` with `T`, using the admin key. Only partners and the coordinator can invite.
3. The link and QR code are `rockgel://join/v1?server=<server URL, percent-encoded>&s=<S, base64url>`. The
   server address travels in the invite, so joiners never type it (R11.11d). The inviter sends it however
   they like (R11.2b), or the joiner scans the QR code on the inviter's screen (R11.2a).

### The request

4. The joiner opens the link, from "Join a wedding" during setup (R2.1, R11.2c) or from the Sharing screen.
   The app shows the consent screen naming the server (R12.5, R11.11c) before connecting.
5. The joiner's phone creates its personal inbox: `PUT /v1/mailboxes/{inbox id}` with its inbox access key,
   then grants its inbox send key the `sender` role.
6. It sends `POST /v1/invites/{T}/request` with
   `0x01 || nonce || AES-GCM(Kinv, nonce, JSON {name, memberId, signingPub, agreementPub, inboxId, inboxSendKey})`.

### The code

7. Both phones compute the 6-digit code from `S` and the exact request bytes:
   `code = (first 4 bytes of HMAC-SHA256(key = HKDF(S, "rockgel/invite/code"), msg = request bytes), as an unsigned
   big-endian integer) mod 1000000`, shown with leading zeros. The inviter sees a join request with the name and
   role (R11.2d) and compares the code with the joiner by phone or video call.

   Someone who has only a leaked link can send a request, but the real invitee won't see their code, so the
   inviter declines. The real invitee's own request then gets `410`, which also tells them to ask again.

### The answer

8. **Declined:** `POST /v1/invites/{T}/decline`. The joiner's next check gets `410`, and nothing was shared.
9. **Approved:** `POST /v1/invites/{T}/approve` with `seal(joiner agreementPub, welcome)`, where the welcome
   holds the role, the server address, and:
   - for a partner or coordinator: `G`, `A`, the epoch, and the roster;
   - for a viewer: `G`, the epoch, and the roster;
   - for a vendor account: its new `V`, and the couple's names and wedding date.
10. The inviter then sends a `roster` message adding the member. For a vendor, it creates the vendor mailbox
    (owner: admin key), grants the vendor access key `reader`, and sends a first `vendor-view`. For anyone
    else, it sends a `snapshot` to the joiner's inbox so they don't have to wait for history.
11. The joiner collects the welcome with `GET /v1/invites/{T}/response`, registers a reader id on its
    mailbox, and syncs.

## Removing a member (R11.6f)

A partner can remove anyone; the coordinator can remove vendor accounts only.

**A partner, coordinator or viewer** has the group secret, so the group moves:

1. The remover makes new `G'` and `A'` with the next epoch. It creates the new group mailbox with the new
   admin key, and grants the new group access key `reader`.
2. For each vendor mailbox: grant the new admin key `owner`, then remove the old admin key's grant.
3. To each remaining partner, coordinator and viewer's inbox, send a `rekey` message holding `G'` (and `A'`
   for partners and the coordinator), the epoch and the new roster, sealed to that phone's agreement key and
   signed by the remover.
4. Send a `snapshot` to the new group mailbox.
5. Delete the old group mailbox. The old group and admin keys now open nothing, so the server forgets them:
   the removed phone gets `401` and no new changes. Open invites made with the old admin key end too, and have
   to be sent again.

A phone receiving `rekey` switches to the new mailbox, registers a new reader id there, resends any changes it
sent in the last 30 days with stamps after the snapshot's (harmless duplicates under last-writer-wins), and
rotates its own inbox send key, publishing the new one in a `roster` change.

**A vendor account** never had the group secret. The remover deletes that vendor's mailbox; the vendor's key
then opens nothing and is forgotten.

**Unlinking a vendor** (R11.3a) leaves the vendor account in the group. The unlinking phone sends a final
`vendor-view` with just the names and date, then a `vendor-rekey` with a new `V'`, sealed to the vendor's
agreement key. It creates the new vendor mailbox, and deletes the old one 30 days later, or sooner once the
vendor phone has moved. Until the vendor is linked again, its views hold only the names and date.

## Leaving

A partner or coordinator who leaves sends a `roster` message saying so, then deletes the group's keys; the
next partner's phone to sync removes them as above. A viewer can't send, so a viewer who leaves just deletes
the keys, and a partner removes them from the Sharing screen. A vendor leaving deletes the wedding's keys from
their phone (R11.3e). A vendor can't send, so partners see "Linked" until they unlink or remove the account.

## Turning sync off

Turning online sync off stops all syncing on that phone; the keys are kept so it can be turned back on. A
partner who turns sharing off for the whole group removes every other member and deletes the group and vendor
mailboxes.

## Versioning

The first byte of every encrypted value is a format version (`0x01`). A phone that receives a version it
doesn't know shows "Update Rockgel to keep syncing" and ignores the message.
