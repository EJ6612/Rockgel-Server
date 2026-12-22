// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Limits on the data the server stores, so a full disk can't stop PostgreSQL and nobody can take the room
// everyone shares. Past a limit, new data is refused with 507; reading, deleting and the hourly clean-up go on
// as normal, and new data is accepted again once space is freed. There are three:
//
//   - the whole server (Config.MaxStorageMB);
//   - each account: the data in the mailboxes and invites it made (Config.MaxAccountMB);
//   - viewers' inboxes, all together: a tenth of the whole. They are the only thing someone with no account can
//     store, so however many are made, the rest stays free for teams.
//
// What counts is the data itself: team clouds and their backups (data they share counted once), messages,
// keyrings, and invite requests and approvals, with rowOverhead for each message and invite. Rows that hold no
// data are limited by number instead (atMost). A request's room is set aside before its body is read and given
// back if nothing is stored. The totals are measured from the database again every minute, which takes in
// deletions and the clean-up.

const (
	// storageRemeasure is how often a stored total is read from the database again.
	storageRemeasure = time.Minute
	// accountRemeasure is how soon an account's total, much quicker to read than the whole server's, is read
	// again when it looks full, so an account that has just deleted something isn't refused for a minute.
	accountRemeasure = 5 * time.Second
	// guestShare is the part of the whole that viewers' inboxes may use: one in this many bytes.
	guestShare = 10
	// guestsWithoutCap is what they may use on a server with no limit on the whole.
	guestsWithoutCap = 1 << 30
)

// guestLimit is what viewers' inboxes may use together on a server that stores up to total bytes; 0 means no limit.
func guestLimit(total int64) int64 {
	if total <= 0 {
		return guestsWithoutCap
	}
	return total / guestShare
}

type storageGauge struct {
	limit      int64 // bytes; 0 means no limit
	whenFull   time.Duration
	mu         sync.Mutex
	used       int64 // as last measured, plus what has been stored since
	pending    int64 // set aside for requests in progress
	measuredAt time.Time
	users      int // reservations using an account's gauge (accountGauges.mu)
}

// reserve sets aside size bytes, measuring the total first if it is due, and says whether they fit.
func (g *storageGauge) reserve(now time.Time, size int64, measure func() (int64, error)) (bool, error) {
	if g.limit <= 0 {
		return true, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	age := now.Sub(g.measuredAt)
	full := g.used+g.pending+size > g.limit
	if g.measuredAt.IsZero() || age >= storageRemeasure || full && age >= g.whenFull {
		used, err := measure()
		if err != nil {
			return false, err
		}
		g.used, g.measuredAt = used, now
	}
	if g.used+g.pending+size > g.limit {
		return false, nil
	}
	g.pending += size
	return true, nil
}

// settle ends a reservation of size bytes, of which stored were stored.
func (g *storageGauge) settle(size, stored int64, remeasure bool) {
	if g.limit <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pending -= size
	g.used += stored
	if remeasure {
		g.measuredAt = time.Time{}
	}
}

// accountGauges holds a gauge for each account that has stored something in the last minute.
type accountGauges struct {
	limit   int64
	mu      sync.Mutex
	open    map[string]*storageGauge
	sweptAt time.Time
}

func (a *accountGauges) get(key string, now time.Time) *storageGauge {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Sub(a.sweptAt) >= storageRemeasure { // forget those whose total would be measured again anyway
		for k, g := range a.open {
			if g.users == 0 && now.Sub(g.measuredAt) >= storageRemeasure {
				delete(a.open, k)
			}
		}
		a.sweptAt = now
	}
	g := a.open[key]
	if g == nil {
		g = &storageGauge{limit: a.limit, whenFull: accountRemeasure}
		a.open[key] = g
	}
	g.users++
	return g
}

func (a *accountGauges) put(g *storageGauge) {
	a.mu.Lock()
	defer a.mu.Unlock()
	g.users--
}

// reservation is room set aside for data on its way. Defer close, and call stored once the data is in.
type reservation struct {
	size, kept int64
	gauges     []*storageGauge
	replaces   bool // it took the place of older data, so an account's total must be measured again
	done       func()
}

func (r *reservation) stored(size int64) { r.kept = size }

func (r *reservation) close() {
	for i, g := range r.gauges {
		g.settle(r.size, r.kept, r.replaces && i == 0)
	}
	r.done()
}

// The totals. $1 is an account, or a mailbox whose maker's account is gone; $2 is rowOverhead.
const (
	allStored = `
		SELECT (SELECT coalesce(sum(size_bytes), 0) FROM (
		            SELECT data_oid, size_bytes FROM team_clouds UNION SELECT data_oid, size_bytes FROM team_cloud_backups) d)
		     + (SELECT coalesce(sum(octet_length(body) + $1::bigint), 0) FROM messages)
		     + (SELECT coalesce(sum(octet_length(keyring)), 0) FROM accounts)
		     + (SELECT coalesce(sum(coalesce(octet_length(join_request), 0) + coalesce(octet_length(approval), 0) + $1::bigint), 0)
		        FROM invites)`
	guestsStored = `
		SELECT coalesce(sum(octet_length(x.body) + $1::bigint), 0) FROM messages x JOIN mailboxes m ON m.id = x.mailbox_id
		WHERE m.kind = 'inbox' AND m.created_by IS NULL`
	accountStored = `
		WITH mine AS (SELECT id FROM mailboxes WHERE created_by = $1 OR id = $1)
		SELECT (SELECT coalesce(sum(size_bytes), 0) FROM (
		            SELECT data_oid, size_bytes FROM team_clouds WHERE mailbox_id IN (SELECT id FROM mine)
		            UNION SELECT data_oid, size_bytes FROM team_cloud_backups WHERE mailbox_id IN (SELECT id FROM mine)) d)
		     + (SELECT coalesce(sum(octet_length(body) + $2::bigint), 0) FROM messages WHERE mailbox_id IN (SELECT id FROM mine))
		     + (SELECT coalesce(sum(coalesce(octet_length(join_request), 0) + coalesce(octet_length(approval), 0) + $2::bigint), 0)
		        FROM invites i JOIN access_keys k ON k.key_hash = i.creator_key_hash WHERE k.account_id = $1)`
)

func (s *Server) measure(ctx context.Context, sql string, args ...any) func() (int64, error) {
	return func() (n int64, err error) {
		err = s.pool.QueryRow(ctx, sql, args...).Scan(&n)
		return n, err
	}
}

// reserveShare sets aside room for size bytes in by's own share, or refuses with 507. Never call it, or
// reserveStorage, inside a transaction: measuring needs a database connection of its own.
func (s *Server) reserveShare(ctx context.Context, by payer, size int64) (*reservation, error) {
	now := s.now()
	g, measure, done := &s.guestStorage, s.measure(ctx, guestsStored, rowOverhead), func() {}
	full := "the server has no room for new data"
	if !by.guest() {
		g, measure = s.accountStorage.get(by.key(), now), s.measure(ctx, accountStored, by.account, rowOverhead)
		done = func() { s.accountStorage.put(g) }
		full = "this account's data has reached the most this server keeps for one account"
	}
	ok, err := g.reserve(now, size, measure)
	if err == nil && !ok {
		err = apiErr(http.StatusInsufficientStorage, full)
	}
	if err != nil {
		done()
		return nil, err
	}
	return &reservation{size: size, gauges: []*storageGauge{g}, done: done}, nil
}

// reserveStorage sets aside room for size more bytes in by's share and in the whole server's, or refuses
// with 507.
func (s *Server) reserveStorage(ctx context.Context, by payer, size int64) (*reservation, error) {
	room, err := s.reserveShare(ctx, by, size)
	if err != nil {
		return nil, err
	}
	ok, err := s.storage.reserve(s.now(), size, s.measure(ctx, allStored, rowOverhead))
	if err == nil && !ok {
		s.warnStorageFull()
		err = apiErr(http.StatusInsufficientStorage, "the server has no room for new data")
	}
	if err != nil {
		room.close()
		return nil, err
	}
	room.gauges = append(room.gauges, &s.storage)
	return room, nil
}

// warnStorageFull logs that the server is full, at most once an hour.
func (s *Server) warnStorageFull() {
	s.storageWarning.mu.Lock()
	defer s.storageWarning.mu.Unlock()
	if now := s.now(); s.storageWarning.at.IsZero() || now.Sub(s.storageWarning.at) >= time.Hour {
		s.storageWarning.at = now
		s.log.Warn("storage cap reached: new data is refused until space is freed", "limitMB", s.storage.limit>>20)
	}
}

// claimedSize is what a request body may hold: its Content-Length, or limit if it doesn't say. More than
// limit is refused with 413 at once.
func claimedSize(r *http.Request, limit int64) (int64, error) {
	if r.ContentLength > limit {
		return 0, errTooLarge()
	}
	if r.ContentLength >= 0 {
		return r.ContentLength, nil
	}
	return limit, nil
}

// atMost answers 409 with msg if count, run just after adding a row, finds more than limit. It bounds the
// rows that hold no data of their own, which the totals above don't count.
func atMost(ctx context.Context, tx pgx.Tx, limit int, msg, count string, args ...any) error {
	var n int
	if err := tx.QueryRow(ctx, count, args...).Scan(&n); err != nil {
		return err
	}
	if n > limit {
		return errConflict(msg)
	}
	return nil
}
