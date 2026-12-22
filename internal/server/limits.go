// SPDX-License-Identifier: AGPL-3.0-or-later

// Package server is the Rockgel server: an HTTPS API for sync mailboxes, team clouds and invites
// that stores only data encrypted on the phones (SRS R11.8). See docs/cloud-api.md.
package server

import "time"

// The numbers the SRS fixes (R11.8d, R11.9, R12), in one place.
const (
	APIVersion = 2
	Version    = "0.2.47"

	MaxCloudBytes       = 32 << 20 // R11.8d: refuse a team cloud copy over 32 MiB
	MaxMessageBytes     = 4 << 20  // R11.8d: one sync message
	MaxInviteBlobBytes  = 64 << 10 // R11.8d: an encrypted join request or approval
	maxJSONBytes        = 16 << 10 // small JSON request bodies
	CloudBackupsKept    = 3        // R11.7e, R11.9a: daily backups of each team cloud
	RequestsPerMinute   = 60       // R11.8d, per access key (one per phone) or invite token
	MaxMessagesPerFetch = 100      // one page of a fetch (docs/cloud-api.md)
	maxFetchBytes       = 1 << 20  // and about 1 MiB of messages a page, but always at least one

	InviteTTL = 72 * time.Hour // R11.2b, R11.9c
	// R11.9c: an approval the joiner has collected but not confirmed is deleted this long after it was
	// first sent. The joiner's phone confirms within seconds; this only covers a phone that never does.
	ApprovalPickupTime = time.Hour
	MessageTTL         = 30 * 24 * time.Hour // R11.9b
	IdleMonths         = 6                   // R11.9d: mailboxes, devices and viewer keys

	// Accounts (R12).
	MaxKeyringBytes      = 256 << 10           // the encrypted keyring
	MaxDevices           = 20                  // R12.4a: devices signed into one account at once
	MaxDeviceName        = 40                  // characters
	AccountIdleMonths    = 12                  // an account unused this long is deleted
	SignInHistory        = 30 * 24 * time.Hour // R12.4d
	ApprovalTTL          = 10 * time.Minute    // R12.5b
	ChallengeTTL         = 10 * time.Minute    // a proof-of-work challenge
	DefaultPowBits       = 22                  // about 4 million hashes, a few seconds on a phone
	AccountsPerIPHour    = 5                   // new accounts from one IP address
	SignInsPerIPMinute   = 20                  // sign-in attempts from one IP address
	FailedSignInsPerHour = 10                  // failed sign-ins for one username from one IP address (checkSignIn)
	failedSignInsTotal   = 10                  // times that, with the password, from all addresses together
	PortalIdle           = 30 * time.Minute    // R12.8e
	PortalMaxAge         = 12 * time.Hour      // R12.8e
	maxOpenChallenges    = 100_000             // challenges held in memory at once

	// So nobody can use up the server's disk (storage.go) or memory (memory.go).
	DefaultAccountMB    = 256     // data in the mailboxes and invites an account made: a 32 MiB team cloud, its backups and more
	DefaultBodyMemoryMB = 24      // memory for large bodies arriving or being sent, for the defaults of 128 MB in all
	MaxInboxBytes       = 1 << 20 // messages waiting in a personal inbox, which gets only new group secrets
	InboxesPerIPHour    = 30      // new inboxes from one IP address for viewers, who have no account
	MaxMailboxes        = 300     // made by one account and not deleted: its groups, and one for each vendor
	MaxInvites          = 200     // open, made by one account
	MaxGrants           = 500     // on one mailbox
	MaxInboxGrants      = 10      // on a personal inbox: its send key, and the next epoch's
	MaxReadersPerDevice = 5       // on one mailbox, where a device needs one
	rowOverhead         = 256     // what a message or invite counts on top of its data
)
