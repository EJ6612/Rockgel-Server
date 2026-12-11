<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# What the Rockgel server stores, and for how long

This is the server section of Rockgel's privacy policy (SRS R11.10c). It applies to the Rockgel server and to
any copy run from this repository without changes.

The server is only used if you create or join a group that syncs online ("Server-first"), or turn on cloud
backup. Both are off until you choose to turn them on.

Online sync stops by itself at the end of the 15th day after your wedding date. The partners and the Day-of Coordinator get
reminders before it does, and a partner can keep it on for 30 more days. When it stops, your group's phones
delete its mailboxes from the server, so nothing about your group stays there. Your plan stays on your
phones, and cloud backup carries on as you set it. See docs/sync-protocol.md, "Sync ends after the wedding".

## What the server can't see

Everything your phone sends is encrypted on the phone first, with keys the server never has. The server can't
read your wedding plan, your vendors, your checklists, or anyone's name. It has no accounts: no email
addresses, phone numbers or passwords. It can't add anyone to your wedding.

## What it stores

| What | Why | Kept |
|---|---|---|
| Encrypted cloud backups, with their date, size and format version | So you can restore them | Your 3 newest. All of them are deleted if not used for 6 months, or when you tap "Delete all" |
| Encrypted sync messages | So your group's phones can exchange changes | Until every phone has fetched them, and never more than 30 days |
| Encrypted invite requests | So someone you invite can join | Until used, declined or cancelled, never more than an hour after the joiner first collects the answer, and never more than 72 hours |
| Mailbox addresses | So phones know where to send changes | Until replaced, or 6 months without use |
| A one-way hash of each access key, and the day it was last used | To check that a request comes from your phone | 6 months without use |

## What it can still see while you're connected

Like any server you connect to, it can see your phone's IP address while connected, how big each message or
backup is, and when it was sent. It doesn't write IP addresses or request contents to any log, and its web
server keeps no access log.

Opening an invite link in a browser loads a page from the group's server (`/join`), so that server sees the
visitor's IP address, as above, and doesn't log it (SRS R11.10c). The invite's secret is the part of the link
after the "#", which browsers never send to a server, so the server never sees it. The page loads nothing
from any other site and sends nothing back.

A group whose sync method is **Wi-Fi only** never contacts the server for sync at all: its phones sync with
each other directly over the same Wi-Fi network (SRS R12).

## No third parties

The server uses no analytics, advertising, error-tracking, content delivery or push services. The only
outside service involved is Let's Encrypt, which issues the server's HTTPS certificate and never sees your
data. The server is hosted by Linode (Akamai Cloud) in Toronto, Canada.
