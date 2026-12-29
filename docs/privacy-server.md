<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# What the Rockgel server stores, and for how long

This is the server section of Rockgel's privacy policy (SRS R11.10c). It applies to the Rockgel server and to
any copy run from this repository without changes. The server shows it at `/privacy`.

You only use the server if you create or join a team that syncs online ("Server-first"). That is off until
you choose to turn it on, and you can use your own server instead. Using
Rockgel on your own, or in a team that syncs only over Wi-Fi, never contacts the server and needs no account.

Online sync stops by itself at the end of the 15th day after your wedding date. The partners and the Day-of
Coordinator get reminders before it does, and a partner can keep it on for 30 more days. When it stops, your
team's devices delete its mailboxes, with its team cloud and backups, from the server. Your plan stays on your
devices, and your local backups carry on as you set them.

## Accounts

Partners, Day-of Coordinators and vendors who sync through the server have an account: a **username** you choose and a password (SRS R12). Viewers don't need one.

- We never ask for your email address, phone number or real name. Choose a username that doesn't identify
  you if you prefer.
- **Your password never reaches the server.** Your device turns it into a key, and the server stores only a
  one-way hash of that key, scrambled again with a secret kept apart from the database. The same goes for
  your recovery code.
- Your account's **keyring** (the secrets that unlock your team's data, including its team cloud backups) is stored encrypted
  with a key only your password or recovery code can open. The server can't read it.
- If you lose both your password and your recovery code, nobody can get your account back, including us.

## What the server can't see

Everything your device sends about your wedding is encrypted on the device first, with keys the server never
has. The server can't read your plan, your vendors, your checklists, anyone's name, or your wedding date. It
can't add anyone to your team.

## What it stores

| What | Why | Kept |
|---|---|---|
| Your username, hashes of your login and recovery keys, your encrypted keyring, the "Require approval" setting, and the days you signed up and last used the account | To sign you in on your devices | Until you delete your account (at once), or 12 months without use |
| Each device signed into your account: its name (such as "Pixel 8", which you can change), platform, a hash of its key, when it signed in and the day it was last used | So you can see and sign out your devices | Until the device signs out or is signed out, or 6 months without use |
| Your **sign-in history**: the time, the **IP address**, and the device or "web portal" of each sign-in | So you can spot sign-ins that weren't you, and so you can still sign in from an address you have used before while someone else is guessing your password | 30 days |
| Sign-ins waiting for approval, with the device's name and IP address | So your other device can approve them | Until answered, or 10 minutes |
| Web portal sessions (a hash of the session cookie) | To keep you signed in to the portal | Until you sign out, 30 minutes without use, or 12 hours |
| Your team's encrypted **team cloud**: one copy of the plan shared by the team, with its version, size, the group epoch it is encrypted for, and when it last changed | So every member's device has the same plan, and a new member or device can load it | Until the team's data is deleted or online sync ends, or 6 months without use |
| Daily backups of the team cloud, with their day, size and epoch | So a partner can restore the plan as it was | The 3 newest, one for each day the plan changed. All of them with the team cloud |
| Which accounts and devices may use each mailbox, and with what role (partner, coordinator, viewer, vendor) | So only your team can read its data | Until access is removed or the mailbox is deleted |
| Encrypted sync messages | So your team's devices can exchange changes | Until every device has fetched them, and never more than 30 days |
| Encrypted invite requests | So someone you invite can join | Until used, declined or cancelled, never more than an hour after the joiner first collects the answer, and never more than 72 hours |
| Mailbox addresses, and which account made each | So devices know where to send changes, and no one account can use up the server's storage | Until replaced, or 6 months without use |
| A one-way hash of each viewer's device key, and the day it was last used | To check that a request comes from that device | Until it opens no mailbox, or 6 months without use |

Apart from the team cloud backups above, the server keeps no copies: data deleted from it is gone.

## Deleting your data

You can do each of these in the app, or on the web portal at `/account`, at any time (SRS R12.7):

- **Delete your account.** At once, with no grace period and no way back, the server deletes your username,
  keys, keyring, devices, sign-in history, personal inbox and your access to every mailbox. If you were your
  team's last partner, the team's data on the server goes too, with its team cloud and backups.
- **Delete your team's data on the server** (partners), with its team cloud and backups. Online sync stops for the whole team; everyone keeps
  the plan on their devices.

Deleting from the server can't reach copies on devices: your plan, with your name and changes, stays on the
other members' devices, and on yours until you delete it.

## What it can still see while you're connected

Like any server you connect to, it can see your device's IP address while connected, how big each message or
team cloud copy is, and when it was sent. Apart from the sign-in history above, it doesn't write IP addresses or
request contents anywhere: its logs record only the kind of request and the answer, and its web server keeps
no access log. To slow down password guessing and stop anyone filling the server, it counts sign-ins, new
accounts and new viewers' inboxes by IP address in memory, for an hour at most.

Opening an invite link in a browser loads a page from the team's server (`/join`), so that server sees the
visitor's IP address, as above, and doesn't log it (SRS R11.10c). The invite's secret is the part of the link
after the "#", which browsers never send to a server, so the server never sees it. The page loads nothing
from any other site and sends nothing back.

The web portal loads nothing from any other site, has no trackers, and sets only its session cookie. Your
password is processed in your browser and never reaches the server.

## No third parties

The server uses no analytics, advertising, error-tracking, content delivery or push services. The only
outside service involved is Let's Encrypt, which issues the server's HTTPS certificate and never sees your
data. The server is hosted by Linode (Akamai Cloud) in Toronto, Canada.
