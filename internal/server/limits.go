// SPDX-License-Identifier: AGPL-3.0-or-later

// Package server is the Rockgel server: an HTTPS API for cloud backups, sync mailboxes and invites
// that stores only data encrypted on the phones (SRS R11.8). See docs/cloud-api.md.
package server

import "time"

// The numbers the SRS fixes (R11.8d, R11.9), in one place.
const (
	APIVersion = 1
	Version    = "0.2.0"

	MaxBackupBytes      = 32 << 20 // R11.8d: refuse backups over 32 MiB
	MaxMessageBytes     = 4 << 20  // one sync message
	MaxInviteBlobBytes  = 64 << 10 // an encrypted join request or approval
	maxJSONBytes        = 16 << 10 // small JSON request bodies
	BackupsKept         = 5        // R11.9a
	RequestsPerMinute   = 60       // R11.8d, per access key (one per phone)
	MaxMessagesPerFetch = 100

	InviteTTL  = 72 * time.Hour      // R11.2b, R11.9c
	MessageTTL = 30 * 24 * time.Hour // R11.9b
	IdleMonths = 12                  // R11.9d
)
