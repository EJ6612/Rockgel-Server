// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net/http"
	"sync"
	"time"
)

// RateLimiter allows at most limit events per window per credential (R11.8d, R12.2c), counted in fixed
// windows. Counters live only in memory and are dropped as soon as their window ends. The per-key limit
// is keyed by a hash of the key; the limits by IP address (docs/cloud-api.md, Limits) are the only place
// an IP address is held outside the sign-in history, for an hour at most.
type RateLimiter struct {
	mu     sync.Mutex
	limit  int
	window int64 // seconds
	now    func() time.Time
	period int64
	counts map[string]int
	msg    string
}

// NewRateLimiter makes a limiter allowing limit requests a minute per credential.
func NewRateLimiter(limit int, now func() time.Time) *RateLimiter {
	return newLimiter(limit, time.Minute, now, "too many requests a minute")
}

func newLimiter(limit int, window time.Duration, now func() time.Time, msg string) *RateLimiter {
	return &RateLimiter{limit: limit, window: int64(window / time.Second), now: now, counts: map[string]int{}, msg: msg}
}

// roll forgets every counter from an earlier window. The caller holds mu.
func (l *RateLimiter) roll() {
	if p := l.now().Unix() / l.window; p != l.period {
		l.period = p
		l.counts = map[string]int{} // a new map, so memory from a busy window is given back
	}
}

// check counts one event and refuses it with 429 past the limit.
func (l *RateLimiter) check(credential string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll()
	l.counts[credential]++
	if l.counts[credential] > l.limit {
		return apiErr(http.StatusTooManyRequests, l.msg)
	}
	return nil
}

// full refuses with 429 if the limit has been reached, without counting anything; add counts one event.
// Together they limit only some outcomes, such as failed sign-ins.
func (l *RateLimiter) full(credential string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll()
	if l.counts[credential] >= l.limit {
		return apiErr(http.StatusTooManyRequests, l.msg)
	}
	return nil
}

// take counts one event, or refuses with 429 if the limit has been reached. undo takes the event back, for one
// that came to nothing. Counting first means events at the same time can't pass the limit together.
func (l *RateLimiter) take(credential string) (undo func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll()
	if l.counts[credential] >= l.limit {
		return nil, apiErr(http.StatusTooManyRequests, l.msg)
	}
	l.counts[credential]++
	period := l.period
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.period == period {
			l.counts[credential]--
		}
	}, nil
}

func (l *RateLimiter) add(credential string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll()
	l.counts[credential]++
}
