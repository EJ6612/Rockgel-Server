// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// A budget for the memory that large bodies hold at once: messages, keyrings and invite blobs, arriving or
// being sent. Team clouds are streamed instead, and small bodies don't need it, so everyday syncing goes on
// however busy the budget is. Without it, a few dozen slow connections holding 4 MiB each would run the server
// out of memory. A request that doesn't fit waits its turn, and gets 503 if that takes too long.
//
// No caller can hold more than maxHold, and people with no account can hold at most a third together, so
// neither can keep the teams' devices waiting (docs/cloud-api.md, Limits).

const (
	maxHold      = 2 * MaxMessageBytes // the largest body, counted twice (Server.hold)
	maxGuestHold = 2 * MaxInboxBytes
	memoryWait   = 20 * time.Second
)

// payer is whose share of the server's memory and storage a request uses. For a mailbox or an invite it is
// the account that made it, whoever sends or reads, so the devices of one team share one part.
type payer struct {
	account []byte // or the mailbox's own id, once the account that made it is gone
	ip      string // someone with no account, by IP address: a viewer's inbox, or a sign-up
}

func (p payer) guest() bool { return p.account == nil }

func (p payer) key() string {
	if p.guest() {
		return "ip:" + p.ip
	}
	return "account:" + string(p.account)
}

type memoryBudget struct {
	mu                sync.Mutex
	limit, guestLimit int64
	used, guestUsed   int64
	callers           map[string]int64
	waiting           []*memoryClaim // oldest first
}

type memoryClaim struct {
	by      payer
	size    int64
	granted chan struct{}
}

func newMemoryBudget(limit int64) *memoryBudget {
	return &memoryBudget{limit: limit, guestLimit: limit / 3, callers: map[string]int64{}}
}

// allowed says whether c is within its caller's and the guests' shares, whatever else is held.
func (b *memoryBudget) allowed(c *memoryClaim) bool {
	if c.by.guest() {
		return b.callers[c.by.key()]+c.size <= maxGuestHold && b.guestUsed+c.size <= b.guestLimit
	}
	return b.callers[c.by.key()]+c.size <= maxHold
}

// grant gives memory to the waiting claims that fit, oldest first. The first that waits only for the total
// holds back those after it, so a stream of small bodies can't keep a large one waiting. The caller holds mu.
func (b *memoryBudget) grant() {
	var rest []*memoryClaim
	full := false
	for _, c := range b.waiting {
		if full || !b.allowed(c) {
			rest = append(rest, c)
			continue
		}
		if b.used+c.size > b.limit {
			full = true
			rest = append(rest, c)
			continue
		}
		b.add(c, c.size)
		close(c.granted)
	}
	b.waiting = rest
}

func (b *memoryBudget) add(c *memoryClaim, size int64) {
	b.used += size
	if c.by.guest() {
		b.guestUsed += size
	}
	key := c.by.key()
	if b.callers[key] += size; b.callers[key] == 0 {
		delete(b.callers, key)
	}
}

func (b *memoryBudget) release(c *memoryClaim) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.add(c, -c.size)
	b.grant()
}

// acquire waits, for wait at most, until size bytes fit in the budget and in the caller's share.
func (b *memoryBudget) acquire(ctx context.Context, by payer, size int64, wait time.Duration) (release func(), err error) {
	most := int64(maxHold)
	if by.guest() {
		most = maxGuestHold
	}
	c := &memoryClaim{by: by, size: min(size, most), granted: make(chan struct{})}
	b.mu.Lock()
	b.waiting = append(b.waiting, c)
	b.grant()
	b.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-c.granted:
		return func() { b.release(c) }, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = apiErr(http.StatusServiceUnavailable, "the server is busy; try again in a moment")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-c.granted: // granted just as the wait ended
		b.add(c, -c.size)
	default:
		for i, w := range b.waiting {
			if w == c {
				b.waiting = append(b.waiting[:i], b.waiting[i+1:]...)
				break
			}
		}
	}
	b.grant()
	return nil, err
}

// hold waits for the memory a body of size bytes needs, then starts the request's time limits again. A body
// counts twice: the copies made on its way to or from the database take about as much as the body itself.
// One no larger than any other request's (maxJSONBytes) goes straight ahead. Never call it inside a
// transaction, which would keep a database connection waiting too.
func (s *Server) hold(w http.ResponseWriter, r *http.Request, by payer, size int64) (release func(), err error) {
	if size <= maxJSONBytes {
		return func() {}, nil
	}
	release, err = s.memory.acquire(r.Context(), by, 2*size, memoryWait)
	if err == nil {
		setDeadlines(w, readTime, writeTime)
	}
	return release, err
}
