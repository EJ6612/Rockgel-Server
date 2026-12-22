# Requirements

What the Rockgel server has done of the [Project Rockgel SRS](#source), and what is left: every launch day
requirement (R1–R16) and stretch requirement (S1–S11), broken down to its numbered parts.

| Status | Meaning |
|---|---|
| ✅ Done | Built and working in this repository |
| 🚧 In progress | Partly built, or built but not yet checked against its success measure |
| ⬜ Not started | Not built yet |
| ➖ | Belongs to another repository (the Android and iOS apps), left out of the counts |

**Source:** SRS "Project Rockgel requirements", revised 21 (19 December 2026). Status as of
version 0.2.47.

**Kept up to date with every pull request.** A pull request that builds, changes or removes anything a
requirement covers changes its rows below in the same pull request. Then run
`python3 scripts/requirements.py` to rewrite the summary, and commit both. The
[Requirements check](.github/workflows/requirements.yml) runs on every pull request: it fails if the summary
doesn't match the rows, or if `REQUIREMENTS.md` wasn't changed and the pull request description doesn't say
`Requirements: no change`. When the SRS is revised, update the rows and the source line above.

## Summary

<!-- summary:start -->
| | ✅ Done | 🚧 In progress | ⬜ Not started |
|---|---|---|---|
| Launch day requirements | 59 | 0 | 0 |
| Stretch requirements | 0 | 0 | 4 |

**Launch day requirements**

| ID | Requirement | Status | Done |
|---|---|---|---|
| [R1](#r1--app-shell-and-navigation) | App shell and navigation | ➖ Not in this repository | – |
| [R2](#r2--onboarding-and-profile) | Onboarding and profile | ➖ Not in this repository | – |
| [R3](#r3--events) | Events | ➖ Not in this repository | – |
| [R4](#r4--day-view-schedule) | Day-view schedule | ➖ Not in this repository | – |
| [R5](#r5--categories) | Categories | ➖ Not in this repository | – |
| [R6](#r6--vendors) | Vendors | ➖ Not in this repository | – |
| [R7](#r7--checklists) | Checklists | ➖ Not in this repository | – |
| [R8](#r8--links-between-events-vendors-and-checklists) | Links between events, vendors and checklists | ➖ Not in this repository | – |
| [R9](#r9--notifications-and-reminders) | Notifications and reminders | ➖ Not in this repository | – |
| [R10](#r10--backup-and-restore) | Backup and restore | ➖ Not in this repository | – |
| [R11](#r11--sharing-online-sync-and-the-team-cloud) | Sharing, online sync and the team cloud | ✅ Done | 34 of 34 |
| [R12](#r12--accounts-and-web-portal) | Accounts and web portal | ✅ Done | 20 of 20 |
| [R13](#r13--wi-fi-sync) | Wi-Fi sync | ➖ Not in this repository | – |
| [R14](#r14--privacy-and-offline-use) | Privacy and offline use | ✅ Done | 2 of 2 |
| [R15](#r15--performance-and-accessibility) | Performance and accessibility | ➖ Not in this repository | – |
| [R16](#r16--releases-and-licence) | Releases and licence | ✅ Done | 3 of 3 |

**Stretch requirements**

| ID | Requirement | Status | Done |
|---|---|---|---|
| [S1](#s1--custom-notification-sound) | Custom notification sound | ➖ Not in this repository | – |
| [S2](#s2--create-linked-items-in-place) | Create linked items in place | ➖ Not in this repository | – |
| [S3](#s3--search) | Search | ➖ Not in this repository | – |
| [S4](#s4--checklist-notes-with-formatting-and-photos) | Checklist notes with formatting and photos | ➖ Not in this repository | – |
| [S5](#s5--premade-checklists) | Premade checklists | ➖ Not in this repository | – |
| [S6](#s6--wedding-colours) | Wedding colours | ➖ Not in this repository | – |
| [S7](#s7--pdf-export-and-vendor-call-sheets) | PDF export and vendor call sheets | ➖ Not in this repository | – |
| [S8](#s8--app-store-listings) | App store listings | ➖ Not in this repository | – |
| [S9](#s9--running-late-mode) | Running-late mode | ➖ Not in this repository | – |
| [S10](#s10--vendors-in-several-weddings) | Vendors in several weddings | ➖ Not in this repository | – |
| [S11](#s11--worker-accounts-for-vendors) | Worker accounts for vendors | ⬜ Not started | 0 of 4 |
<!-- summary:end -->

## Launch day requirements (Section 2a)

Most requirements are for the apps. Each one with a server part is broken down below; the rest are marked
➖ and tracked in [ProjectRockgel](https://github.com/EJ6612/ProjectRockgel/blob/main/REQUIREMENTS.md) (Android)
and [Project-iRockgel](https://github.com/EJ6612/Project-iRockgel/blob/main/REQUIREMENTS.md) (iOS).

### R1 | App shell and navigation

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R1 | App only | ➖ App | |

### R2 | Onboarding and profile

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R2 | App only | ➖ App | |

### R3 | Events

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R3 | App only | ➖ App | |

### R4 | Day-view schedule

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R4 | App only | ➖ App | |

### R5 | Categories

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R5 | App only | ➖ App | |

### R6 | Vendors

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R6 | App only | ➖ App | |

### R7 | Checklists

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R7 | App only | ➖ App | |

### R8 | Links between events, vendors and checklists

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R8 | App only | ➖ App | |

### R9 | Notifications and reminders

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R9 | App only | ➖ App | |

### R10 | Backup and restore

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R10 | App only (local backups) | ➖ App | Team cloud backups are R11.7 |

### R11 | Sharing, online sync and the team cloud

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R11.1b | Role limits, with open invites counted | ➖ App | Enforced by the partners' phones |
| R11.2b | Invite links on the group's server, secret after the "#" | ✅ Done | `POST /v2/invites` and the `/join` page |
| R11.2d | Join requests and approvals passed on encrypted | ✅ Done | |
| R11.3b | Vendors read only their own share | ✅ Done | Vendor mailboxes, read by the linked vendor account |
| R11.4b | Encrypted mailboxes read under random ids; messages deleted once every reader has them | ✅ Done | |
| R11.4c | No push services | ✅ Done | |
| R11.6d | The invite's secret never reaches the server | ✅ Done | |
| R11.6f | New mailbox and personal inboxes when the group secret is replaced | ✅ Done | |
| R11.6g | The server can never add a member or a device | ✅ Done | |
| R11.7a | One team cloud per server-first group | ✅ Done | |
| R11.7b | Updates only from partners' and the coordinator's devices, made from the newest copy | ✅ Done | |
| R11.7c | Partners, coordinator and viewers read it; vendors can't | ✅ Done | |
| R11.7d | Moves with the group to a new mailbox | ✅ Done | `POST …/cloud/move` |
| R11.7e | One backup for each day the plan changed, 3 kept | ✅ Done | |
| R11.7f | A partner restores a backup as the next version | ✅ Done | `POST …/cloud/restore` |
| R11.7i | Deleted with the group's other data | ✅ Done | |
| R11.8a | HTTPS API for accounts, team cloud, mailboxes and invites | ✅ Done | [docs/cloud-api.md](docs/cloud-api.md) |
| R11.8b | Every request checked against a hashed per-device access key | ✅ Done | |
| R11.8c | The database holds only hashes, encrypted data and the account records listed | ✅ Done | |
| R11.8d | Size and rate limits; HTTPS only | ✅ Done | `internal/server/limits.go`; storage per account and for viewers' inboxes (`storage.go`), and memory for large bodies (`memory.go`) |
| R11.8e | No third-party services | ✅ Done | |
| R11.8f | Invite page that loads nothing from elsewhere and never sees the secret | ✅ Done | |
| R11.9a | Team cloud backups only on changed days, 3 kept | ✅ Done | |
| R11.9b | Messages deleted once fetched, or after 30 days | ✅ Done | |
| R11.9c | Invites deleted when finished, or after 72 hours | ✅ Done | |
| R11.9d | Team clouds and mailboxes unused for 6 months deleted | ✅ Done | |
| R11.9e | Logs keep no IP addresses or request contents | ✅ Done | |
| R11.9f | IP addresses only in sign-in history (30 days) and in memory for rate limits | ✅ Done | |
| R11.9g | Accounts unused for 12 months deleted; no database backups | ✅ Done | |
| R11.10a | Hosted on Linode, Toronto, with PostgreSQL | ✅ Done | `rockgel.ej6612.dev` |
| R11.10b | Open source with Docker Compose and instructions | ✅ Done | [README.md](README.md) |
| R11.10c | Privacy policy says what is stored and for how long | ✅ Done | [docs/privacy-server.md](docs/privacy-server.md), served at `/privacy` |
| R11.10d | Terms of use published | ✅ Done | [docs/terms-of-use.md](docs/terms-of-use.md), served at `/terms` |
| R11.11b | Apps can check the server's HTTPS and API version | ✅ Done | `GET /v2/info` |
| R11.12 | Server API and sync protocol documented | ✅ Done | [docs/cloud-api.md](docs/cloud-api.md), [docs/sync-protocol.md](docs/sync-protocol.md) |

### R12 | Accounts and web portal

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R12.1a | Accounts for partners, coordinators and vendors; viewers use a device key | ✅ Done | |
| R12.2a | Username 3–30 letters, digits or underscores, unique ignoring case, fixed | ✅ Done | The password checks happen on the device |
| R12.2c | Proof of work checked, and new accounts per IP address limited | ✅ Done | |
| R12.3a | Stores only a hash of the login key | ✅ Done | Peppered; see the README |
| R12.3b | Stores the keyring encrypted | ✅ Done | |
| R12.4a | Up to 20 devices per account | ✅ Done | |
| R12.4c | Each device has its own access key | ✅ Done | |
| R12.4d | Devices and 30 days of sign-ins listed | ✅ Done | |
| R12.4e | Signing out a device cuts it off at once | ✅ Done | |
| R12.5 | Optional approval of new sign-ins, ending after 10 minutes | ✅ Done | |
| R12.6 | Password and recovery code changes need the current one | ✅ Done | |
| R12.7a | Account deletion at once, in the app and on the portal | ✅ Done | |
| R12.7b | Deletion removes everything the account has | ✅ Done | |
| R12.7e | A partner can delete the team's data | ✅ Done | |
| R12.8a | Web portal; the password is processed in the browser | ✅ Done | `/account` |
| R12.8b | Shows account and team status, never planning data | ✅ Done | Vendors are shown only to their own team's partners and coordinator |
| R12.8c | Deletes a team's data or the account | ✅ Done | |
| R12.8d | Links to the privacy policy, terms and the app stores on every page | ✅ Done | |
| R12.8e | Can't create accounts; loads nothing from elsewhere; 30-minute and 12-hour session | ✅ Done | Browser checks in `e2e/` |
| R12.9 | Accounts, devices and the portal documented | ✅ Done | |

### R13 | Wi-Fi sync

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R13 | App only: Wi-Fi sync never uses the server | ➖ App | |

### R14 | Privacy and offline use

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R14.3 | No third-party tracking in the server | ✅ Done | |
| R14.6 | Receives only data encrypted on the phone | ✅ Done | |

### R15 | Performance and accessibility

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R15 | App only | ➖ App | |

### R16 | Releases and licence

| ID | Requirement | Status | Notes |
|---|---|---|---|
| R16.3b | Server under AGPL-3.0-or-later | ✅ Done | |
| R16.3c | LICENSE starts with "Copyright (C) 2026 Elijah Dodge" | ✅ Done | |
| R16.3d | SPDX identifier in every source file | ✅ Done | |

## Stretch requirements (Section 2b)

### S1 | Custom notification sound

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S1 | App only | ➖ App | |

### S2 | Create linked items in place

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S2 | App only | ➖ App | |

### S3 | Search

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S3 | App only | ➖ App | |

### S4 | Checklist notes with formatting and photos

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S4.3 | Notes and photos synced | ➖ App | Fits the existing size limits; nothing new on the server |

### S5 | Premade checklists

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S5 | App only | ➖ App | |

### S6 | Wedding colours

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S6 | App only (synced as encrypted plan data) | ➖ App | |

### S7 | PDF export and vendor call sheets

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S7 | App only | ➖ App | |

### S8 | App store listings

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S8 | App only | ➖ App | |

### S9 | Running-late mode

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S9 | App only | ➖ App | |

### S10 | Vendors in several weddings

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S10 | App only | ➖ App | |

### S11 | Worker accounts for vendors

| ID | Requirement | Status | Notes |
|---|---|---|---|
| S11.1 | Vendor accounts add worker accounts by an invite only they can make | ⬜ Not started | |
| S11.2 | Workers read the vendor's share, read-only | ⬜ Not started | |
| S11.3 | Removing a worker cuts off all their devices at once | ⬜ Not started | |
| S11.4 | The team sees the vendor once, with the number of workers | ⬜ Not started | |
