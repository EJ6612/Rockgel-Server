// SPDX-License-Identifier: AGPL-3.0-or-later

// Package server is the Rockgel server: an HTTPS API for cloud backups, sync mailboxes and invites
// that stores only data encrypted on the phones (SRS R11.8). See docs/cloud-api.md.
package server

import "time"

// The numbers the SRS fixes (R11.8d, R11.9), in one place.
const (
	APIVersion = 1
	Version    = "0.2.19"

	MaxBackupBytes      = 32 << 20 // R11.8d: refuse backups over 32 MiB
	MaxMessageBytes     = 4 << 20  // R11.8d: one sync message
	MaxInviteBlobBytes  = 64 << 10 // R11.8d: an encrypted join request or approval
	maxJSONBytes        = 16 << 10 // small JSON request bodies
	BackupsKept         = 3        // R11.9a
	RequestsPerMinute   = 60       // R11.8d, per access key (one per phone) or invite token
	MaxMessagesPerFetch = 100      // one page of a fetch (docs/cloud-api.md)
	maxFetchBytes       = 1 << 20  // and about 1 MiB of messages a page, but always at least one

	InviteTTL = 72 * time.Hour // R11.2b, R11.9c
	// R11.9c: an approval the joiner has collected but not confirmed is deleted this long after it was
	// first sent. The joiner's phone confirms within seconds; this only covers a phone that never does.
	ApprovalPickupTime = time.Hour
	MessageTTL         = 30 * 24 * time.Hour // R11.9b
	IdleMonths         = 6                   // R11.9d
)
