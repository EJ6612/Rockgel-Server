// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// A cap on the data the server stores, so a full disk can't stop PostgreSQL. The per-key rate limit and
// the limits on new accounts alone can't stop clients from filling the disk with team clouds or messages. Past the cap, new data is refused with 507; reading, deleting and the
// hourly clean-up go on as normal, and new data is accepted again once space is freed.
//
// What counts is the data itself: team clouds and their backups (data they share counted once), messages, keyrings, and invite requests and approvals. Each request is
// counted as it is accepted, and the total is measured from the database again every minute, which
// takes in deletions, the clean-up and uploads that failed.

// storageRemeasure is how often the stored total is read from the database again.
const storageRemeasure = time.Minute

type storageGauge struct {
	limit      int64 // bytes; 0 means no limit
	mu         sync.Mutex
	used       int64
	measuredAt time.Time
}

func errStorageFull() error {
	return apiErr(http.StatusInsufficientStorage, "the server has no room for new data")
}

// reserveStorage refuses with 507 if storing up to size more bytes would pass the cap, and otherwise
// counts them as stored.
func (s *Server) reserveStorage(ctx context.Context, size int64) error {
	g := &s.storage
	if g.limit <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if now := s.now(); g.measuredAt.IsZero() || now.Sub(g.measuredAt) >= storageRemeasure {
		var used int64
		if err := s.pool.QueryRow(ctx, `
			SELECT (SELECT coalesce(sum(size_bytes), 0) FROM (
			            SELECT data_oid, size_bytes FROM team_clouds UNION SELECT data_oid, size_bytes FROM team_cloud_backups) d)
			     + (SELECT coalesce(sum(octet_length(body)), 0) FROM messages)
			     + (SELECT coalesce(sum(octet_length(keyring)), 0) FROM accounts)
			     + (SELECT coalesce(sum(coalesce(octet_length(join_request), 0) + coalesce(octet_length(approval), 0)), 0)
			        FROM invites)`).Scan(&used); err != nil {
			return err
		}
		if used >= g.limit && g.used < g.limit { // log once each time the cap is reached
			s.log.Warn("storage cap reached: new data is refused until space is freed", "limitMB", g.limit>>20)
		}
		g.used, g.measuredAt = used, now
	}
	if g.used+size > g.limit {
		return errStorageFull()
	}
	g.used += size
	return nil
}

// claimedSize is what a request body may hold: its Content-Length, or limit if it doesn't say.
func claimedSize(r *http.Request, limit int64) int64 {
	if r.ContentLength >= 0 && r.ContentLength <= limit {
		return r.ContentLength
	}
	return limit
}
