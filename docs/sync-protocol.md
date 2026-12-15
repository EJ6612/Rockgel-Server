<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Rockgel sync protocol, version 2

How Rockgel devices share a wedding plan, through the server or directly over Wi-Fi (SRS R11.1–R11.7, R11.12,
R12, R13). The server calls are in [cloud-api.md](cloud-api.md). Both apps must follow this document exactly;
anything they disagree on breaks sync between Android and iPhone.

**Design rules.** The server only stores and forwards opaque bytes about a plan (R11.8c). Everything is
encrypted and signed on the devices (R11.6a, R11.6e). Only members' devices can add someone to a group, and
only an account's own devices can add a device to it (R11.6g). Only primitives that both javax.crypto
(Android 9 and later) and CryptoKit or CommonCrypto provide are used.

A **device** is a phone or tablet. Where this document says "phone", any device is meant.

Version 2 adds accounts, and several devices for each person who has one (R12). Version 1 was never released,
so nothing moves across.

## Sync methods (R11.1e, R13.1)

When a partner creates a group, they choose its **sync method**, which is fixed for the group's life:

| Method | `method` | Online sync (server) | Wi-Fi sync | Joining and removing | Ends |
|---|---|---|---|---|---|
| Server-first | `server` | Yes | Yes, as a backup | Through the server only, in person too (R13.1b) | 15 days after the wedding, or 45 if extended |
| Wi-Fi only | `wifi` | Never: no mailboxes, inboxes, server invites or online sync consent screen (R13.1a) | Yes | In person over Wi-Fi ([Joining over Wi-Fi](#joining-over-wi-fi)) | Never |

`method` is part of the group record, which every welcome and `snapshot` carries. No message can change it;
a phone ignores one that tries. To switch, a partner starts a new group of the other kind (R11.1e) and the
members join it again; the plan stays on every phone.

Accounts (R12) are used only in server-first groups. In a Wi-Fi-only group no member has an account, and each
member uses one device, as do viewers in any group.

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
signed    = JSON { "from": <memberId>, "device": <deviceId>, "epoch": <n>,
                   "payload": base64url(inner bytes),
                   "sig": base64url(ECDSA(device signing key, "rockgel/msg/v1" || mailboxId || inner bytes)) }
body      = 0x01 || nonce || AES-GCM(mailboxKey, nonce, signed bytes, aad = "rockgel/v1" || mailboxId)
```

Signing the exact `inner` bytes avoids any need for both apps to produce identical JSON. `mailboxKey` is the
encryption key of the mailbox (below). Messages to a personal inbox use `seal` to the inbox owner instead of
`mailboxKey`.

A phone **drops** an envelope that fails to decrypt, whose `device` isn't one of member `from`'s devices in
the roster, whose signature doesn't verify against that device's signing key, whose `epoch` isn't the
current one, or whose sender's role may not make that change (R11.6e).

## Accounts and devices (R12)

In a server-first group, every partner, the Day-of Coordinator and every vendor has an account on the group's
server ([cloud-api.md](cloud-api.md#accounts)), and can use it on several devices at once (R12.4a). Viewers
have no account and use one device.

A **member** is a person in the roster; a **device** is one phone or tablet of theirs. Permissions belong to
members: a member's role, name and place in the limits (R11.1b) are the same on all their devices. Each
device signs what it sends with its own key, so one device can be signed out without touching the member's
others (R12.4c).

### The keyring

The keyring ([cloud-api.md](cloud-api.md#the-keyring)) holds everything a new device needs except the plan:

```json
{
  "version": 1,
  "identity": { "signingPrivate": "<PKCS#8>", "agreementPrivate": "<PKCS#8>",
                "signingPub": "<X.509>", "agreementPub": "<X.509>" },
  "inboxSecret": "<32 bytes>",
  "teams": [ {
    "group": { "...": "the group record" }, "server": "<address>", "role": "partner",
    "memberId": "<16 bytes>", "secret": "<G>", "epoch": 3,
    "earlierSecrets": [ { "epoch": 2, "secret": "<G>", "roster": [ "<that epoch's roster entries>" ] } ],
    "vendorSecrets": { "<vendor member id>": "<V>" }
  } ]
}
```

- `identity`: the member's **identity keys**, an ECDSA P-256 signing key pair and an ECDH P-256 agreement key
  pair, made when the account is created. Their public halves are in the roster, and in the keyring too, so a
  new device can make its certificate and recognise its member in the roster without deriving them.
- `inboxSecret`: sets the member's personal inbox ([Keys](#keys)).
- `teams`: one entry per team the account is in. The apps are in at most one team at a time; the list leaves
  room for more (S10). A vendor's entry holds its own `V`; a partner's or coordinator's holds every vendor's.
- `earlierSecrets`: on a partner's account only, each earlier group secret with that epoch's roster, kept for
  as long as a team cloud backup from that epoch is kept, so a partner can still restore it (R11.7g,
  [Backups and earlier secrets](#backups-and-earlier-secrets)).

There is no backup key: an account has no cloud backups of its own. Its team's plan is in the
[team cloud](#the-team-cloud-r117), encrypted with the group's secret.

A device that changes any of this (joining, a new epoch, a new vendor secret, leaving) writes the keyring back
([cloud-api.md](cloud-api.md#get-v2accountkeyring-and-put-v2accountkeyring)), merging with a newer version
first. Each device also keeps the account key and the keyring in the Android Keystore or the iOS Keychain.

### Device ids, keys and certificates

Each device makes, and never shares, a **device id** (16 random bytes), a **device signing key pair** (ECDSA
P-256) and a **device secret** `P` (32 random bytes), from which its device key comes ([Keys](#keys)).

A device's **certificate** ties it to its member:

```
cert    = JSON { "member": <memberId>, "device": <deviceId>, "signingPub": <device signing public key>, "issued": <time> }
certSig = ECDSA(identity signing key, "rockgel/device-cert/v1" || cert bytes)
```

`member`, `device` and `signingPub` are base64url, as everywhere; `issued` is Unix time in milliseconds. The
roster carries `cert` as the base64url of the exact bytes that were signed, never re-encoded, so every phone
checks the signature over the same bytes. A certificate is valid for a roster entry only if its `member` and
`device` match the entry and the device, and its `signingPub` matches the device's.

The roster lists each member's devices with their certificates. A member with one device and no account (a
viewer, or anyone in a Wi-Fi-only group) has a single device whose id is the member id and whose signing key is
the identity signing key, with no certificate.

### Signing in on a new device (R12.4b)

1. The device signs in ([cloud-api.md](cloud-api.md#post-v2sessions-sign-in-on-a-device-r124)), with approval
   if the account asks for it (R12.5), and opens the keyring with the password or the recovery code.
2. For each team in the keyring, it makes its certificate and sends a `roster` change `device-add` on the
   group mailbox. Its account's grants already let it use the group mailbox, the vendor mailboxes and the
   member's inbox.
3. It registers a reader id on each, and syncs.
4. The plan comes from the team cloud (R12.4b, [Loading it](#loading-it)), so no other device has to be
   online. A new device that has only the keyring (no roster yet) accepts the team cloud if it is signed by a
   partner's or the coordinator's device that the cloud's own roster certifies, and checks everything after it
   against that roster.

A `device-add` is accepted only from the group mailbox, never over Wi-Fi: only there has the server checked
that the device is signed into the account ([Signing out a device](#signing-out-a-device)).

### Signing out a device

A device is signed out (R12.4e) by itself, from another device of the account, or from the web portal. The
server deletes its key and readers at once, so it can no longer reach any mailbox. Then:

1. Another device of the same member, if there is one, sends a `roster` change `device-remove`.
2. At every sync, each partner's device compares the roster with the group mailbox's member list
   ([cloud-api.md](cloud-api.md#get-v2mailboxesmailboxmembers-who-may-use-a-mailbox)). A device in the roster
   that the server no longer lists is gone. One device acts for the partners: of the partners, the one with
   the lowest member id, and of that partner's devices the server still lists, the one with the lowest id. It
   sends `device-remove` for each gone device, if nobody has.
3. The signed-out device still holds `G`, so that partner's device then replaces it, exactly as in [Removing a
   member](#removing-a-member-r116f), keeping every member.

From the `device-remove` on, every device drops envelopes signed by that device, and over Wi-Fi it fails the
membership check. A device that finds itself signed out deletes the account's keys and keyring, keeps its
plan, and says it is signed out.

### Approval (R12.5)

With the account's approval setting on, a new device or the web portal gets a 6-digit code from the server and
waits. A signed-in device of the account shows the request, with the device's name or "web portal" and the IP
address, when its user opens the app; the user approves only if the codes match. Signing in with the recovery
code needs no approval.

### Passwords and the recovery code

The recovery code opens the keyring when the password is lost (R12.3c); the app then asks for a new password.
Changing the password or the recovery code wraps the same account key `A` again, so the keyring doesn't change
and the other devices stay signed in.

### Deleting an account (R12.7)

If it can reach the team, the app first leaves it ([Leaving](#leaving)), so the team hears at once. Then the
server deletes the account and all its grants ([cloud-api.md](cloud-api.md#delete-v2account-delete-the-account-r127)).
Either way, the remaining partners' devices find the account missing from the member list at their next sync,
and the one with the lowest member id removes the member ([Removing a member](#removing-a-member-r116f)). If
the account was the team's last partner, the team's mailboxes had no other owner and are already gone ([When a
team's server data is deleted](#when-a-teams-server-data-is-deleted)).

## Keys

Per **device**, kept in the Android Keystore or the iOS Keychain: the device id, signing key pair and device
secret `P` above, and a **reader id** (16 random bytes) for each mailbox it reads.

Per **member**: a **member id** (16 random bytes, identifying the member in the group), the identity keys, and,
in a server-first group, a personal inbox. For an account they are in the keyring; for a viewer, on their one
device.

| Value | Derivation | Used for |
|---|---|---|
| **Device key** | `HKDF(P, "rockgel/device/access")` | The device's access to the server ([cloud-api.md](cloud-api.md#device-keys)) |
| Inbox id | `HKDF(I, "rockgel/inbox/mailbox")` | The member's personal inbox |
| Inbox send key for epoch `n` | `HKDF(I, "rockgel/inbox/send/" || n in decimal)` | Shared with the group so other members can send to the inbox; replaced at every new epoch |

`I` is the keyring's `inboxSecret` for an account, and `HKDF(P, "rockgel/inbox/secret")` for a viewer. An
account's inbox is owned by the account, so all its devices read it; a viewer's is owned by its device key.

**Every device has its own device key**, so the server's limit of 60 requests a minute applies to each device,
not to a whole group (R11.8d), and one device's access can be taken away without touching anyone else's.

Shared secrets, each 32 random bytes, only set a mailbox's address and encrypt what's in it. They give no
access to the server on their own:

| Secret | Held by | Mailbox id | Encryption key |
|---|---|---|---|
| Group secret `G` (per epoch) | Partners, Day-of Coordinator, viewers. Never vendors (R11.6b) | `HKDF(G, "rockgel/group/mailbox")` | `HKDF(G, "rockgel/group/encrypt")` |
| Vendor secret `V` (one per vendor account) | That vendor, partners, Day-of Coordinator (R11.6c) | `HKDF(V, "rockgel/vendor/mailbox")` | `HKDF(V, "rockgel/vendor/encrypt")` |

Messages to a personal inbox are sealed to the member's identity agreement key instead.

Who may use each mailbox, as server grants (see the roles in [cloud-api.md](cloud-api.md#mailboxes)):

| Mailbox | `owner` | `writer` | `reader` | `sender` |
|---|---|---|---|---|
| Group | Each partner's account | The coordinator's account | Each viewer's device key | |
| Vendor | Each partner's and the coordinator's account | | That vendor's account | |
| Personal inbox | The member's account, or the viewer's device key | | | The current inbox send key |

So viewers and vendors can only read (R11.1d), and only partners can change who may use the group mailbox
(R11.1c). Every phone also drops changes signed by a viewer or vendor (R11.6e), in case a modified app tries.
A vendor's devices get `403` on the group mailbox.

## The roster

The roster is the group's list of members, kept on every partner, coordinator and viewer phone. Each entry
has: member id, role (`partner`, `coordinator`, `viewer`, `vendor`), the name the member shares (R11.5a), the
identity signing and agreement public keys, the member's devices (device id, device signing public key,
certificate), for an account its account id, for a viewer `SHA-256` of its device key, the inbox id and current
inbox send key (not for vendors, and not in Wi-Fi-only groups), and for vendors the id of the linked vendor in
Vendors (R11.3a), if any. A vendor's devices aren't listed, because vendors never sign anything.

A vendor's phone has no roster. Its welcome, and every `vendor-view`, carries the member ids, names, identity
signing keys and devices of the partners and the coordinator, which is all it needs to check who signed what
it receives and who it may sync with over Wi-Fi. It trusts the device list of the newest view.

Roster changes are `roster` messages on the group mailbox. A phone applies one only if its signer may make it
(R11.1c):

| Change | Partner | Coordinator |
|---|---|---|
| Add, remove or change the role of a partner, coordinator or viewer | ✓ | |
| Add, link, unlink or remove a vendor account | ✓ | ✓ |
| Change own name | ✓ (own entry) | ✓ (own entry) |
| Add or remove one of their own devices (`device-add`, `device-remove`, from the group mailbox only) | ✓ (own entry) | ✓ (own entry) |
| Remove a device the server no longer lists ([Signing out a device](#signing-out-a-device)) | ✓ | |

A roster entry, in `snapshot`, `rekey` and the `add` and `update` roster changes:

```json
{
  "id": "<member id>", "role": "partner", "name": "Alex",
  "signingPub": "<X.509>", "agreementPub": "<X.509>",
  "devices": [ { "id": "<device id>", "signingPub": "<X.509>", "cert": "<cert bytes>", "certSig": "<signature>" } ],
  "accountId": "<account id>",
  "deviceKeyHash": null,
  "inboxId": "<inbox id>", "inboxSendKey": "<send key>",
  "vendorId": null
}
```

A viewer has `deviceKeyHash` instead of `accountId`, and one device with neither `cert` nor `certSig`. Fields
that don't apply are left out or `null`.

A `roster` change is `{"type": "roster", "action": <add|update|remove|device-add|device-remove>,
"member": ..., "device": ...}`. A member who leaves sends `remove` for their own entry. For `add`, `update`
and `remove`, `member` is the roster entry; for `device-add` and `device-remove` it is the member id, so that
phones change only that member's device list.
`device-add` carries `"device": {"id", "signingPub", "cert", "certSig"}` and is signed by the new device, whose
certificate proves the member's identity key made it. `device-remove` carries `"device": <device id>`.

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
| `snapshot` | Over Wi-Fi only; a server-first group keeps the same payload in its [team cloud](#the-team-cloud-r117) | The whole plan and roster |
| `restore` | Group mailbox | A partner restored a team cloud backup: the backup's day and the new cloud version (see Restoring a backup) |
| `rekey` | Each remaining member's inbox | A new group secret and epoch (see Removing a member) |
| `vendor-view` | A vendor mailbox | Everything that vendor may see (R11.3b, R11.3c) |
| `vendor-rekey` | A vendor mailbox | A new vendor secret, sealed to the vendor's agreement key |
| `sync-extend` | Group mailbox | A partner's choice to keep syncing 30 more days (see Sync ends after the wedding) |
| `invite` | Group mailbox | An invite opened or closed, so it counts toward the role limits (see The roster) |
| `rekey-bundle` | The new group mailbox | Every remaining member's sealed `rekey`, for passing on over Wi-Fi (see Removing a member) |

In a Wi-Fi-only group, "on the group mailbox" means sent over Wi-Fi, encrypted and signed exactly as if it
were on the group mailbox ([Wi-Fi sync](#wi-fi-sync-r13)).

The `rekey` and `rekey-bundle` payloads are:

```
rekey        = { "type": "rekey", "secret": <G'>, "epoch": <n>, "roster": <the new roster>,
                 "readers": { <device id>: <reader id>, ... } }
rekey-bundle = { "type": "rekey-bundle", "epoch": <n>,
                 "rekeys": [ { "member": <member id>, "sealed": <that member's sealed rekey> }, ... ] }
```

`readers` holds a reader id the remover registered on the new group mailbox for each of the member's devices,
so that messages sent there before the device moves are kept for it. It is empty in a Wi-Fi-only group.

### Changes and conflicts

Online sync carries events, categories, vendors, checklists, checklist items, links between them, and the
wedding date; not the theme or backup settings (R11.4e). Each change is either `upsert` with the item's id,
type and complete fields, or `delete` with its id and type. A link between two items is an item of its own,
so linking never conflicts with editing either item.

Every change carries a **hybrid logical clock** stamp `[wallMillis, counter, deviceId]`, compared in that
order; the member who made it is the owner of `deviceId`, so two devices of one person never tie. When two members change the same item, the change with the larger stamp wins, whichever arrives first
("the most recent change is kept", R11.4e). Deletions are kept as tombstones for 12 months so a late
`upsert` can't bring an item back.

Each device keeps an outbox. Changes made offline wait there and are sent at the next sync (R11.4d).

### A sync

When the app opens, when the user taps Sync now, about once a minute while the Sharing screen is open, and,
on the wedding day only, about every 15 minutes in the background (R11.4b):

1. Send everything in the outbox to the group mailbox.
2. Fetch messages after the last sequence number seen, until `more` is false.
3. Decrypt, verify and apply each one, in order, skipping any already applied: one that arrived over Wi-Fi
   first has the same bytes, so the same id ([The log](#the-log)).
4. Acknowledge up to the last one applied, with this phone's reader id.
5. On a partner's or the coordinator's phone, send on the envelopes this phone received over Wi-Fi in the
   last 30 days that it has not yet seen on the group mailbox, exactly as received (R13.4c). Viewers can't
   send, but the author's own phone sends its changes from its outbox anyway.
6. If the sync changed anything a vendor sees, and this phone is a partner's or the coordinator's, send each
   affected vendor a fresh `vendor-view`.
7. On a partner's device, fetch the group mailbox's member list, and act on any account that is gone
   ([Leaving](#leaving)) or device that was signed out ([Signing out a device](#signing-out-a-device)).
8. On a partner's or the coordinator's device that sent changes in step 1 or 5, update the team cloud
   ([Keeping it up to date](#keeping-it-up-to-date)).

Every phone reads every change from the same mailbox, so changes reach all partners, the coordinator and
viewers even if they never sync at the same time (R11.4e). There is no push service (R11.4c).

### What a vendor receives

A `vendor-view` is the complete set of what that vendor may see, replacing the previous one: the couple's
names, the wedding date, the coordinator's name, and, if linked, the events linked to their vendor (title,
date, start and end times, location) and the checklists linked to them that are marked "Share with vendor"
(R11.3b). An unlinked vendor account gets only the names and the date (R11.3c). Notes, other events, other
vendors and other checklists never go into it, so they never reach the vendor's phone (R11.6c). The vendor
keeps the view with the largest stamp.

## The team cloud (R11.7)

Each **server-first** group has one team cloud on its group mailbox
([cloud-api.md](cloud-api.md#team-cloud-r117)): the whole plan and roster, so a device can get the plan
without waiting for another member to be online. Nobody uploads or downloads it by hand. A Wi-Fi-only group
has none and never contacts a server (R11.7a). Vendors never get it: their accounts have no grant on the group
mailbox, and they receive only their `vendor-view` (R11.3b).

### Format

```
inner     = the snapshot payload: JSON { "type": "snapshot", "group": ..., "roster": [...], "items": [...], "tombstones": [...] }
signed    = JSON { "from": <memberId>, "device": <deviceId>, "epoch": <n>,
                   "payload": base64url(inner bytes),
                   "sig": base64url(ECDSA(device signing key, "rockgel/cloud/v1" || epoch || inner bytes)) }
cloudKey  = HKDF(G, "rockgel/group/cloud")
body      = 0x01 || epoch || nonce || AES-GCM(cloudKey, nonce, signed bytes, aad = "rockgel/cloud/v1" || epoch)
```

`epoch` is 4 bytes, big-endian. `items` holds every item with its fields and stamp, as in an `upsert`, and
`tombstones` the deletions still kept. The epoch is outside the encryption so a device can tell which group
secret opens a copy; it is also sent to the server in `Rockgel-Cloud-Epoch`. A device drops a copy whose
signer isn't a partner's or the coordinator's device in the roster of that epoch, or whose signature doesn't
verify (R11.6e).

### Keeping it up to date

After a sync in which a partner's or the coordinator's device sent changes (A sync, step 8; R11.7b):

1. It builds the copy from its own plan, which already holds every change it has fetched.
2. It sends `PUT /v2/mailboxes/{group}/cloud` with `Rockgel-Cloud-Base` set to the version it last read or
   wrote.
3. On `409`, it reads the current copy, merges it into its plan item by item by stamp (as for changes), and
   tries again with the new base.

A device that couldn't update (offline, or closed first) keeps a flag and tries again at its next sync.
Devices that only received changes don't update the cloud, because the device that sent them does. Viewers
never update it; the server would refuse them.

### Loading it

A device reads the team cloud, merges it into its plan by stamp, and then syncs from the mailbox as usual
(R11.7c):

- when it joins ([Joining](#joining), step 11), instead of waiting for another member's history;
- when it signs in to an account ([Signing in on a new device](#signing-in-on-a-new-device-r124b));
- when it moves to a new group mailbox after a `rekey`;
- when messages it never fetched have expired (R11.9b): the first message it fetches has a sequence number
  more than one above the last it saw.

### Backups and earlier secrets

The server makes the daily backups and keeps the 3 newest ([cloud-api.md](cloud-api.md#daily-backups)). A
backup stays encrypted for the epoch it was made in, so each partner's device keeps every earlier group
secret, with that epoch's roster, in the keyring's `earlierSecrets` for as long as the list of backups has one
from that epoch (R11.7g). It checks the list after each `rekey` and once a day while syncing, and drops secrets
no backup needs.

### Restoring a backup

Only a partner can restore (R11.7f). The app says that restoring replaces the plan for the whole team, and asks
the partner to confirm. Then the partner's device:

1. Downloads the backup, opens it with the group secret of its epoch, and checks its signature against that
   epoch's roster.
2. Builds the restored plan with fresh stamps from its own clock: every item in the backup, and a tombstone
   for every item in the current plan that the backup doesn't have. The fresh stamps make the restored plan win
   under last-writer-wins on every device. The roster isn't restored: it stays as it is now.
3. Encrypts it for the current epoch and sends it with `POST /v2/mailboxes/{group}/cloud/restore`.
4. Sends a `restore` message on the group mailbox with the backup's day and the new cloud version, and each
   vendor a fresh `vendor-view`.

A device that receives `restore` from a partner loads that cloud version and replaces its plan with it. A
`restore` signed by anyone else is dropped (R11.6e). Changes still in a device's outbox are sent as usual; any
made before the restore lose to it under last-writer-wins. A backup that can't be opened is refused as in
R10.3 and R10.4, and nothing changes.

## Creating a group

A partner turns on sharing and chooses the sync method (R11.1e). For `server`, the app first shows the consent
screen naming the server (R14.5, R11.11c), and the partner signs in or creates an account there (R12.1a).
Their device makes `G` (epoch 1) and a roster with the partner as the only member. For `server` it also
creates the group mailbox (`kind` `group`) and, if the account has none, its inbox, both owned by the
account, uploads the first team cloud (base `0`), and adds the team to the keyring. For `wifi` it contacts
nothing.

## Joining

This section is joining a **server-first** group, in person or from afar: both go through the server
(R11.2e, R13.1b). For Wi-Fi-only groups, see [Joining over Wi-Fi](#joining-over-wi-fi).

### The invite

1. The inviter's phone picks the role, checks the limits (counting open invites, see The roster), makes a
   fresh 32-byte secret `S`, and sends an `invite` message saying it is open.
2. It derives `T = HKDF(S, "rockgel/invite/token")` and `Kinv = HKDF(S, "rockgel/invite/key")`, and calls
   `POST /v2/invites` with `T`, using its own device key. Only that device can see the request and answer it.
   A partner can invite anyone. The coordinator can invite vendors only (R11.1c); the server enforces this
   too, because only partners own the group mailbox and can give a new phone access to it.
3. The invite link is an ordinary https address on the group's server (R11.2b):

   ```
   https://<server>/join#v2.<role>.<S, base64url, 43 characters>
   ```

   where `<server>` is the server's address as the group uses it (host, and path if any, without a final
   `/`), and `<role>` is `partner`, `coordinator`, `viewer` or `vendor`. The role is there so the joiner's app
   knows before asking whether its user must sign in (R12.1a); it isn't secret, and the app trusts only the
   role in the welcome. The QR code holds the same link. The server address travels in the invite, so joiners never type it
   (R11.11d). The inviter sends the link however they like (R11.2b), or the joiner scans the QR code on the
   inviter's screen (R11.2a). Everything after `#` is a URL fragment, which browsers and apps never send to a
   server, so the server never sees `S` (R11.6d).

   Opened in a browser, the link loads the server's invite page ([cloud-api.md](cloud-api.md#invite-page)),
   which offers to open the app with `rockgel://join/v2?server=<server, percent-encoded>&r=<role>&s=<S>` and says
   where to get the app (R11.2c, R11.8f). The apps accept the invite in any of these forms: the https link
   (scanned, pasted into "I have an invite", or shared to the app), or the `rockgel://` link from the page.
   From the https link, the app takes the server address as everything before `/join`. The app registers no
   universal links or App Links (R11.8f).

### The request

4. The joiner opens the link, from "I have an invite" during setup (R2.2, R11.2c) or from the Sharing screen.
   The app shows the consent screen naming the server (R14.5, R11.11c) before connecting. For a partner,
   coordinator or vendor invite, the joiner then signs in or creates an account on that server (R12.1a).
5. Unless it is a vendor's, the joiner's device creates the member's personal inbox if there is none
   (`PUT /v2/mailboxes/{inbox id}` with `kind` `inbox`, by the account or, for a viewer, the device key), then
   grants the inbox send key for epoch 1 the `sender` role.
6. It sends `POST /v2/invites/{T}/request` with
   `0x01 || nonce || AES-GCM(Kinv, nonce, JSON {name, memberId, identitySigningPub, identityAgreementPub, accountId, deviceKeyHash, device, inboxId, inboxSendKey})`,
   where `accountId` and `device` (its id, signing key and certificate) are for an account, and
   `deviceKeyHash`, `SHA-256` of a viewer's device key, is for a viewer; the others are `null`. The device key
   itself never leaves the device.

### The code

7. Both phones compute the 6-digit code from `S` and the exact request bytes:
   `code = (first 4 bytes of HMAC-SHA256(key = HKDF(S, "rockgel/invite/code"), msg = request bytes), as an unsigned
   big-endian integer) mod 1000000`, shown with leading zeros. The inviter sees a join request with the name and
   role (R11.2d) and compares the code with the joiner by phone or video call.

   Someone who has only a leaked link can send a request, but the real invitee won't see their code, so the
   inviter declines. The real invitee's own request then gets `410`, which also tells them to ask again.

### The answer

8. **Declined:** `POST /v2/invites/{T}/decline`. The joiner's next check gets `410`, and nothing was shared.
9. **Approved:** first the inviter's device gives the joiner access:
   - a partner's account: `owner` of the group mailbox and of every vendor mailbox;
   - the coordinator's account: `writer` on the group mailbox, and `owner` of every vendor mailbox;
   - a viewer's device key, by `deviceKeyHash`: `reader` on the group mailbox;
   - a vendor's account: the inviter creates that vendor's mailbox (`kind` `vendor`), grants every partner's
     and the coordinator's account `owner` of it, and grants the vendor's account `reader`.

   The server refuses the first, second and fourth to anything but an account, so these roles always have one
   (R12.1a).

   Then it calls `POST /v2/invites/{T}/approve` with `seal(joiner identityAgreementPub, welcome)`, where the welcome
   holds the role, the group record (with `method`), the server address, and either `G`, the epoch and the
   roster (partner, coordinator, viewer), or the new `V` with the couple's names, the wedding date, and the
   partners' and coordinator's ids, names and signing keys (vendor).
10. The inviter sends a `roster` message adding the member. For a vendor, it sends a first `vendor-view`. For
    anyone else, it then updates the team cloud, so the cloud's roster includes the joiner.
11. The joiner collects the welcome with `GET /v2/invites/{T}/response` and stores it (for an account, in the
    keyring too), then confirms with `DELETE /v2/invites/{T}/response`, which deletes the invite. It registers
    a reader id on its mailbox. A partner, coordinator or viewer then loads the plan from the team cloud
    ([Loading it](#loading-it)). Every joiner then syncs.

When the invite is used, declined, cancelled or expires, the inviting phone sends an `invite` message saying it
is closed.

If a call in steps 6–11 gets no answer, the phone repeats it with exactly the same bytes, which is safe
([cloud-api.md](cloud-api.md#invites), "Retrying"): it keeps the request and the sealed welcome until the invite is done. A
`410` on a repeated confirmation means the first one arrived.

## Removing a member (R11.6f)

A partner can remove anyone; the coordinator can remove vendor accounts only.

**A partner, coordinator or viewer** has the group secret, so the group moves:

The same steps replace the group secret after a device is signed out, with no member removed ([Signing out a
device](#signing-out-a-device)).

1. The remover makes a new `G'` with the next epoch, and creates the new group mailbox with its account.
2. It grants each remaining member's account, or viewer's device key, its role on the new mailbox (the ids
   and hashes are in the roster), and registers a reader there for each of their devices.
3. If the removed member was a partner or the coordinator, it removes their account's grant from every vendor
   mailbox.
4. To each remaining partner, coordinator and viewer's inbox, it sends a `rekey` message holding `G'`, the
   epoch, the new roster and the readers, sealed to that member's identity agreement key and signed by the
   remover.
5. It uploads the team cloud, encrypted for the new epoch, to the new group mailbox (base `0`), and moves the
   old mailbox's team cloud backups there with `POST /v2/mailboxes/{new}/cloud/move` (R11.7d); the removed
   member can't read the new copy. It then sends a `rekey-bundle` holding every one of those sealed
   `rekey` messages with its recipient's member id. Every member who moves to the new epoch keeps the bundle
   for 30 days, so a member who missed their `rekey` while away from the server can get it over Wi-Fi from
   any other member (R13.5c, [Passing on a new group secret](#passing-on-a-new-group-secret)).
6. It deletes the old group mailbox, with its team cloud. The removed member's devices then get `404` there (a viewer's device key,
   left with no grant, may be forgotten and get `401`), and no new changes. Invites it had open end too.
   Everyone else keeps their own access.

A device receiving `rekey` switches to the new mailbox, using the reader id it was given, writes the new
secret to the keyring (a partner's device moves the old one to `earlierSecrets` while a backup from that epoch
is kept), loads the team cloud, and resends any changes it sent in the last 30 days with stamps after the
cloud's (harmless duplicates under last-writer-wins). The first device of each member to move also replaces the
member's inbox send key: it grants the key for the new epoch the `sender` role on the inbox, removes the old
key's grant, and sends a `roster` change with the new key. The removed member then can't send to anyone's
inbox.

In a **Wi-Fi-only group** (R13.5b) the steps are the same without the server: the remover makes `G'`, the
next epoch, the new roster, the sealed `rekey` messages and the `rekey-bundle`, and moves to the new epoch at
once. There is no mailbox to create, grant or delete, and no inbox: each remaining member gets their `rekey`
at their next Wi-Fi sync with a phone that has the bundle, and the removed phone fails the membership check
from then on.

**A vendor account** never had the group secret. The remover deletes that vendor's mailbox, so the vendor's
account has no grant there any more. In a Wi-Fi-only group, phones simply drop that vendor's `V` and stop
looking for it.

**Unlinking a vendor** (R11.3a) leaves the vendor account in the group. The unlinking phone sends a final
`vendor-view` with just the names and date, then a `vendor-rekey` with a new `V'`, sealed to the vendor's
agreement key. It creates the new vendor mailbox with the same grants (partners and coordinator `owner`, the
vendor's account `reader`), and deletes the old one 30 days later, or sooner once the vendor's devices have moved. Until the vendor is linked again, its views hold only the names and date.
In a Wi-Fi-only group there is no mailbox: the final view and the `vendor-rekey` reach the vendor at its next
Wi-Fi sync with a partner's or the coordinator's phone.

## Leaving

A partner or coordinator who leaves sends a `roster` message saying so, then deletes the group's keys; the
next partner's phone to sync removes them as above. A viewer can't send, so a viewer who leaves just deletes
the keys, and a partner removes them from the Sharing screen. A vendor leaving deletes the wedding's keys from
their phone (R11.3e). A vendor can't send, so partners see "Linked" until they unlink or remove the account.

A member who leaves on one device leaves on all of them: the team is taken out of the keyring, and their other
devices delete its keys at their next sync. A member whose account was deleted (R12.7) has left too: partners'
devices see the account missing from the member list (A sync, step 7) and remove them, even without a
`roster` message.

## Sync ends after the wedding

This applies to **server-first** groups only. A Wi-Fi-only group has no end date and no reminders: its
members can sync over Wi-Fi for as long as they stay in the group (R13.4e).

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
group stops at the same moment (R11.4f, R13.4e): the app no longer offers Sync over Wi-Fi for it, and the
phone stops announcing or looking for the group's tags. The plan stays on
every phone, read-only for viewers and vendors as before; nothing is deleted from the phones. Changes made
after that are not shared.

The partners' phones then delete the group mailbox and the vendor mailboxes from the server, and every phone
deletes its own inbox. Keys left with no mailbox are then forgotten by the server, so nothing about the group
remains there. A phone that was offline and syncs later gets `401` or `404` and stops quietly. Anything a phone
could not delete is removed by the server after 6 months without use (R11.9d).

The team cloud and its backups go with the group mailbox (R11.4f, R11.7i). Every phone keeps its plan, and
its local backups (R10) continue as the user set them.

To share again after syncing has stopped, a partner turns sharing on again, which starts a new group; the
others join it as before.

## Turning sync off

Turning online sync off stops all syncing on that phone, online and over Wi-Fi; the keys are kept so it can be
turned back on. A partner who turns sharing off for the whole group removes every other member and deletes the
group and vendor mailboxes, with the team cloud and its backups (in a Wi-Fi-only group, there are none to
delete).

## When a team's server data is deleted

A partner can delete the team's data on the server from the web portal (R12.7e), and the team's mailboxes are
deleted with the account of its last partner (R12.7c). Either way the team cloud and its backups go with the
group mailbox (R11.7i). A device that then gets `404` for the group mailbox,
and finds no `rekey` in its inbox, treats it as the end of online sync, as in [When syncing
stops](#when-syncing-stops): it keeps the plan, stops syncing online and over Wi-Fi, and says that the team's
data was deleted from the server. A partner can start a new team from the plan.

A removed member's devices get the same `404`, because the old group mailbox is deleted, and they find no
`rekey` either. A device can't tell the two apart, so it says it is no longer in the team: it was removed, or
the team's data was deleted from the server.

A device that gets `401` with an account key has been signed out (R12.4e), and says so. A viewer's device that
gets `401`, or any device that gets `403` with no `rekey` waiting, has been removed.

## Wi-Fi sync (R13)

Members whose phones are on the same Wi-Fi network can sync directly, with no internet and no server. In a
Wi-Fi-only group this is the only way to sync; in a server-first group it is a backup for when the server
can't be reached (R13.3b), such as at a venue with no signal. The discovery and connection steps are adapted
from Rockgel's earlier partner-only Wi-Fi sync, now for every role.

### Permission

On Android 17 and later the app holds `ACCESS_LOCAL_NETWORK`, and on iOS it declares
`NSLocalNetworkUsageDescription` and `NSBonjourServices` = `_rockgel-sync._tcp`. Each app asks for local
network access before the first Wi-Fi join or sync (R13.1d).

### Wi-Fi keys and tags

```
groupWifi   = HKDF(G, "rockgel/wifi/group")              // per epoch, partners, coordinator, viewers
vendorWifi  = HKDF(V, "rockgel/wifi/vendor")             // per vendor secret, that vendor and partners/coordinator
joinWifi    = HKDF(S, "rockgel/wifi/join")               // per invite, Wi-Fi-only groups
tag(k, h)   = hex(first 8 bytes of HMAC-SHA256(k, "rockgel/wifi/tag" || h))   // 16 hex characters
```

`h` is the number of whole hours since 1970-01-01 UTC, as an 8-byte big-endian integer, so tags change every
hour and others on the network can't follow a phone by its tag (R13.6c).

While syncing, a phone **announces** one tag: a partner's, coordinator's or viewer's phone announces
`tag(groupWifi)` for its current epoch, and a vendor's phone `tag(vendorWifi)` for its current `V`. It
**looks for**, allowing the previous and next hour for clock differences:

- the group's tag for the current epoch, and for the previous epoch for 30 days after a rekey, so it finds
  members who missed it (partners, coordinator and viewers);
- each vendor's tag, current and, for 30 days after a `vendor-rekey`, previous (partners and coordinator
  only, R13.4d).

A vendor's phone can't compute the group's tag, so it looks for nothing: it announces its own tag and waits
for a partner's or the coordinator's phone to find it and connect.

### Finding each other

Each phone listens on a free TCP port and registers a DNS-SD service (RFC 6763) of type
`_rockgel-sync._tcp`, named `Rockgel-<i>`, with TXT attributes `t` (the tag it announces) and `i` (a random
value that changes each time the app opens, so a phone can skip its own service). A phone connects to every
service whose `t` it is looking for and whose `i` isn't its own, up to 8 at once, retrying every 2 seconds a
device that doesn't answer. Found services are resolved one at a time, because older Android versions fail
a lookup started while another is running, and an IPv4 address is preferred.

A phone announces and looks only after its user taps **Sync over Wi-Fi** (R13.3a), and only for up to 60
seconds. It syncs once with each member it finds that is also syncing, then stops (R13.3c). Wi-Fi sync never
starts on its own, and a phone announces nothing at any other time. If two phones connect to each other at
once, the one with the larger `i` closes its outgoing connection.

### Connection

The connection is encrypted with fresh keys every time (R13.6a). `k` is the key for the tag that was matched:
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

**Until the other phone proves it is a member**, anyone on the network could be on the other end (R13.6b,
R13.6d):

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
hello = { "type": "hello", "protocol": 2, "memberId", "device", "epoch", "name", "role",
          "lastSeen": <largest stamp applied from the group, or null>,
          "sig": base64url(ECDSA(device signing key, "rockgel/wifi/hello/v1" || transcript)) }
```

The receiver checks that `memberId` is in its **current** roster (a vendor's phone: one of the partners or the
coordinator it knows), that `device` is one of that member's devices there, that `sig` verifies with that
device's signing key, and that the role matches. A vendor's devices aren't in any roster, so a partner's or
coordinator's phone checks a vendor's `hello` against the vendor's identity key, which every device of the
vendor holds in its keyring. Signing
the transcript ties the proof to this connection, so it can't be replayed. Only then does the server send
its own `hello`, which the client checks the same way. A phone that fails is closed and not tried again in
this sync (R13.6b): a removed member, or a signed-out device, still holds the old `G`, but is no longer in the
roster.

Each `hello` also updates the sender's name in the roster and the Sharing screen, as in R11.5 (R13.5a). A
`protocol` the phone doesn't know is reported as "Update Rockgel on both phones" once the other phone is
proven.

If one phone's `epoch` is behind the other's, the connection is used only to pass on a new group secret
(below), then closed; the behind phone looks again with its new tag for the rest of its 60 seconds.

### The log

Wi-Fi sync carries the **same envelopes** as the group mailbox, byte for byte (R13.4b): each one keeps its
author's signature however many phones it passes through, so every phone checks the author and their role
(R11.6e) exactly as for one from the server.

Every partner, coordinator and viewer phone keeps a **log** of the group envelopes of the current epoch from
the last 30 days: those it made and those it received, over Wi-Fi or from the mailbox. An envelope's **id** is
`SHA-256(body)`. A phone applies each id once, whichever way it came (R13.4c); the hybrid logical clock stamps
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

### Syncing with a vendor (R13.4d)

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
other phone can read it (R13.5b, R13.5c). A removed member's phone fails the check and gets nothing.

Vendors get a new `V` the same way, from the `vendor-rekey` in their Wi-Fi sync with a partner's or the
coordinator's phone.

### Joining over Wi-Fi

Only in a **Wi-Fi-only** group (R13.2). In a server-first group, joining always goes through the server, even
in person (R13.1b).

1. The inviter's phone picks the role, checks the limits (counting open invites), makes `S`, records an
   `invite` message saying it is open, and shows the QR code `rockgel://join/v2?r=<role>&s=<S, base64url>`. With no
   `server`, the link means a Wi-Fi join. The invite lasts while the inviter keeps the screen open.
2. The inviter's phone announces `tag(joinWifi)`. The joiner scans the code (R11.2a), the app asks for local
   network access, and the phone looks for that tag and connects. There is no consent screen, because no
   server is used.
3. The joiner sends `{"type": "join", "request": <bytes>}`, where the request is encrypted with `Kinv` exactly
   as in [The request](#the-request), step 6, with `accountId`, `deviceKeyHash`, `device`, `inboxId` and
   `inboxSendKey` all `null`: a Wi-Fi-only group has no accounts and no inboxes.
4. Both phones show the 6-digit code of [The code](#the-code) and both users must confirm that it matches.
   Each phone sends `{"type": "confirm"}` once its user does, or `{"type": "reject"}`. A reject, or no answer
   from either user within 2 minutes, cancels joining with nothing saved (R13.2b).
5. Once both have confirmed, the inviter sends `{"type": "welcome", "sealed": seal(joiner identityAgreementPub,
   welcome)}`, with the same contents as for a server-first group but no server address and `method` set to
   `wifi`, plus a `snapshot` for a partner, coordinator or viewer, or the first `vendor-view` for a vendor
   (R13.2d).
6. Joining finishes only once both phones have saved it (R13.2c): the joiner stores the welcome as pending and
   sends `{"type": "saved"}`; the inviter then adds the member to the roster (a `roster` message), records the
   invite as closed, and sends `{"type": "done"}`; the joiner then makes the welcome final. If the connection
   drops in between, the joiner reconnects for the rest of the 2 minutes and repeats `saved`, which the inviter
   answers with `done` again. A joiner that never gets `done` discards the welcome and says joining didn't
   finish; if the inviter had already added them, a partner removes the entry from the Sharing screen.

The roles, the limits and who may invite are the same as in a server-first group (R11.1, R13.2c).

### Removing and leaving over Wi-Fi

Removing a member, unlinking a vendor and leaving work as in [Removing a member](#removing-a-member-r116f) and
[Leaving](#leaving), with the messages spread over Wi-Fi instead of the server (R13.5b). In a server-first
group, removing a member always goes through the server (R13.1b), so a phone that can't reach the server
says so instead.

### When Wi-Fi sync stops

In a server-first group, Wi-Fi sync stops when online sync stops (R13.4e, [Sync ends after the
wedding](#sync-ends-after-the-wedding)); changes made after that are not shared. A Wi-Fi-only group has no end
date.

## Versioning

The first byte of every encrypted value is a format version (`0x01`). Invite links start with `v2.`, Wi-Fi
connections start with `RGW1` and carry `protocol` (2) in their `hello`. A phone that receives a version it
doesn't know shows "Update Rockgel to keep syncing" and ignores the message.
