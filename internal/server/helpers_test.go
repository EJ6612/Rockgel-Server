// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// testClock is a clock tests can move forward.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

var (
	poolOnce sync.Once
	pool     *pgxpool.Pool
	poolErr  error
)

// testPool connects to the throwaway database named by ROCKGEL_TEST_DATABASE_URL.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("ROCKGEL_TEST_DATABASE_URL")
	if url == "" {
		t.Fatal("Set ROCKGEL_TEST_DATABASE_URL to a throwaway PostgreSQL database, e.g. " +
			"postgres://rockgel:rockgel@127.0.0.1:55432/rockgel_test?sslmode=disable. scripts/test-db.sh starts one with Docker.")
	}
	poolOnce.Do(func() {
		ctx := context.Background()
		pool, poolErr = Connect(ctx, Config{DatabaseURL: url, DBPoolSize: 4})
		if poolErr == nil {
			poolErr = Migrate(ctx, pool)
		}
	})
	if poolErr != nil {
		t.Fatal(poolErr)
	}
	return pool
}

type testEnv struct {
	t     *testing.T
	url   string
	clock *testClock
	pool  *pgxpool.Pool
}

// newEnv starts a server on a fresh database with a test clock and (by default) a generous rate limit.
func newEnv(t *testing.T, requestsPerMinute int) *testEnv {
	t.Helper()
	return newEnvWith(t, requestsPerMinute, Config{MaxBackupTransfers: 4})
}

// newEnvWith is newEnv with other settings.
func newEnvWith(t *testing.T, requestsPerMinute int, cfg Config) *testEnv {
	t.Helper()
	p := testPool(t)
	if _, err := p.Exec(context.Background(),
		"TRUNCATE invites, messages, mailbox_readers, mailbox_grants, mailboxes, backups, access_keys; "+
			"SELECT lo_unlink(oid) FROM pg_largeobject_metadata"); err != nil {
		t.Fatal(err)
	}
	clock := &testClock{now: time.Date(2027, 4, 17, 12, 0, 0, 0, time.UTC)}
	if requestsPerMinute == 0 {
		requestsPerMinute = 100_000
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(p, cfg, clock.Now, NewRateLimiter(requestsPerMinute, clock.Now), log)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{t: t, url: ts.URL, clock: clock, pool: p}
}

func randomBytes(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }
func newKey() string           { return encode(randomBytes(32)) }
func newID() string            { return encode(randomBytes(32)) }
func newReader() string        { return encode(randomBytes(16)) }
func hashOf(key string) string { k, _ := decode(key, 32); return encode(sum256(k)) }

type resp struct {
	status int
	body   []byte
	header http.Header
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("not JSON (%d): %s", r.status, r.body)
	}
	return m
}

// do sends a request. key may be ""; body may be nil, []byte (octet-stream) or string (JSON).
func (e *testEnv) do(method, path, key string, body any, headers ...string) resp {
	e.t.Helper()
	var rd io.Reader
	ctype := ""
	switch b := body.(type) {
	case []byte:
		rd, ctype = bytes.NewReader(b), "application/octet-stream"
	case string:
		rd, ctype = bytes.NewReader([]byte(b)), "application/json"
	}
	req, err := http.NewRequest(method, e.url+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, data, res.Header}
}

func (e *testEnv) upload(key string, data []byte) resp {
	return e.do("POST", "/v1/backups", key, data, "Rockgel-Backup-Format", "1")
}
func (e *testEnv) send(key, mailbox string, data []byte) resp {
	return e.do("POST", "/v1/mailboxes/"+mailbox+"/messages", key, data)
}
func (e *testEnv) grant(owner, mailbox, key, role string) resp {
	return e.do("PUT", "/v1/mailboxes/"+mailbox+"/grants/"+hashOf(key), owner, `{"role":"`+role+`"}`)
}
func (e *testEnv) count(table string) int {
	var n int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func expect(t *testing.T, want int, got resp) {
	t.Helper()
	if got.status != want {
		t.Fatalf("status %d, want %d: %s", got.status, want, got.body)
	}
}
