// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net/http"
	"sync"
	"time"
)

// RateLimiter allows at most limit requests per minute per credential (R11.8d), counted in fixed
// one-minute windows. Counters live only in memory, are keyed by a hash of the credential (never an
// IP address), and are dropped as soon as their minute ends.
type RateLimiter struct {
	mu     sync.Mutex
	limit  int
	now    func() time.Time
	minute int64
	counts map[string]int
}

// NewRateLimiter makes a limiter allowing limit requests a minute per credential.
func NewRateLimiter(limit int, now func() time.Time) *RateLimiter {
	return &RateLimiter{limit: limit, now: now, counts: map[string]int{}}
}

func (l *RateLimiter) check(credential string) error {
	m := l.now().Unix() / 60
	l.mu.Lock()
	defer l.mu.Unlock()
	if m != l.minute { // a new minute: forget every counter from the last one
		l.minute = m
		l.counts = map[string]int{} // a new map, so memory from a busy minute is given back
	}
	l.counts[credential]++
	if l.counts[credential] > l.limit {
		return apiErr(http.StatusTooManyRequests, "too many requests a minute")
	}
	return nil
}
