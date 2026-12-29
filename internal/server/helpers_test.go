// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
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
	srv   *Server
}

// testPowBits keeps the proof of work quick in tests.
const testPowBits = 4

// newEnv starts a server on a fresh database with a test clock and (by default) generous limits.
func newEnv(t *testing.T, requestsPerMinute int) *testEnv {
	t.Helper()
	return newEnvWith(t, requestsPerMinute, Config{MaxBackupTransfers: 4})
}

// generous fills in limits high enough not to get in a test's way, where the test sets none.
func generous(cfg Config) Config {
	if cfg.PowBits == 0 {
		cfg.PowBits = testPowBits
	}
	if cfg.AccountsPerIPHour == 0 {
		cfg.AccountsPerIPHour = 10_000
	}
	if cfg.InboxesPerIPHour == 0 {
		cfg.InboxesPerIPHour = 10_000
	}
	if cfg.SignInsPerIPMinute == 0 {
		cfg.SignInsPerIPMinute = 10_000
	}
	if cfg.LoginPepper == nil {
		cfg.LoginPepper = testPepper
	}
	return cfg
}

// testPepper is the login pepper the tests use, so every account test goes through the keyed hashes.
var testPepper = bytes.Repeat([]byte{0x5a}, PepperBytes)

// newEnvWith is newEnv with other settings.
func newEnvWith(t *testing.T, requestsPerMinute int, cfg Config) *testEnv {
	t.Helper()
	return startEnv(t, requestsPerMinute, generous(cfg))
}

// startEnv empties the database, prepares cfg's login pepper and starts a server with exactly cfg.
func startEnv(t *testing.T, requestsPerMinute int, cfg Config) *testEnv {
	t.Helper()
	p := testPool(t)
	if _, err := p.Exec(context.Background(),
		"TRUNCATE invites, messages, mailbox_readers, mailbox_grants, team_cloud_backups, team_clouds, mailboxes, access_keys, "+
			"sign_ins, approvals, portal_sessions, accounts, server_settings; "+
			"SELECT lo_unlink(oid) FROM pg_largeobject_metadata"); err != nil {
		t.Fatal(err)
	}
	if requestsPerMinute == 0 {
		requestsPerMinute = 100_000
	}
	e := &testEnv{t: t, clock: &testClock{now: time.Date(2027, 4, 17, 12, 0, 0, 0, time.UTC)}, pool: p}
	e.restart(requestsPerMinute, cfg)
	return e
}

// restart prepares cfg's login pepper on the same database, as the server does at start-up, then serves
// with a new server made from cfg. The database and clock are kept.
func (e *testEnv) restart(requestsPerMinute int, cfg Config) {
	e.t.Helper()
	if err := PrepareLoginPepper(context.Background(), e.pool, cfg.LoginPepper); err != nil {
		e.t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(e.pool, cfg, e.clock.Now, NewRateLimiter(requestsPerMinute, e.clock.Now), log)
	ts := httptest.NewServer(s.Handler())
	e.t.Cleanup(ts.Close)
	e.url, e.srv = ts.URL, s
}

// newUUIDForTest is a well-formed backup id that names no backup.
func newUUIDForTest() string {
	return "00000000-0000-4000-8000-" + fmt.Sprintf("%012x", randomBytes(6))
}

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

// putCloud updates mailbox's team cloud from version base, encrypted for epoch 1.
func (e *testEnv) putCloud(key, mailbox string, base int, data []byte) resp {
	return e.do("PUT", "/v2/mailboxes/"+mailbox+"/cloud", key, data,
		"Rockgel-Cloud-Base", strconv.Itoa(base), "Rockgel-Cloud-Epoch", "1")
}

// getCloud reads mailbox's team cloud.
func (e *testEnv) getCloud(key, mailbox string) resp {
	return e.do("GET", "/v2/mailboxes/"+mailbox+"/cloud", key, nil)
}

// cloudBackupDays lists the days of mailbox's team cloud backups, newest first.
func (e *testEnv) cloudBackupDays(key, mailbox string) []string {
	e.t.Helper()
	r := e.do("GET", "/v2/mailboxes/"+mailbox+"/cloud/backups", key, nil)
	expect(e.t, 200, r)
	days := []string{}
	for _, b := range r.json(e.t)["backups"].([]any) {
		days = append(days, b.(map[string]any)["day"].(string))
	}
	return days
}

// testTeam is a server-first team as the devices set it up (docs/sync-protocol.md): a partner's account
// owning the group mailbox, the coordinator's account writing to it, a viewer's device key reading it, and a
// vendor's account reading its own vendor mailbox.
type testTeam struct {
	partner, coordinator, vendor *testAccount
	viewer                       string // the viewer's device key
	group, vendorBox             string
}

func (e *testEnv) newTeam() *testTeam {
	e.t.Helper()
	tm := &testTeam{partner: e.newAccount("JaneDoe88"), coordinator: e.newAccount("Coord"), vendor: e.newAccount("PhotoCo"),
		viewer: newKey(), group: newID(), vendorBox: newID()}
	p := tm.partner.key
	expect(e.t, 201, e.mailbox(p, tm.group, "group"))
	expect(e.t, 204, e.grantAccount(p, tm.group, tm.coordinator, "writer"))
	expect(e.t, 204, e.grantKey(p, tm.group, tm.viewer, "reader"))
	expect(e.t, 201, e.mailbox(p, tm.vendorBox, "vendor"))
	expect(e.t, 204, e.grantAccount(p, tm.vendorBox, tm.vendor, "reader"))
	return tm
}
func (e *testEnv) send(key, mailbox string, data []byte) resp {
	return e.do("POST", "/v2/mailboxes/"+mailbox+"/messages", key, data)
}
func (e *testEnv) mailbox(key, mailbox, kind string) resp {
	return e.do("PUT", "/v2/mailboxes/"+mailbox, key, `{"kind":"`+kind+`"}`)
}

// grantKey grants a plain key (a viewer's device key or an inbox send key) a role.
func (e *testEnv) grantKey(owner, mailbox, key, role string) resp {
	return e.do("PUT", "/v2/mailboxes/"+mailbox+"/grants/keys/"+hashOf(key), owner, `{"role":"`+role+`"}`)
}

// grantAccount grants an account a role.
func (e *testEnv) grantAccount(owner, mailbox string, a *testAccount, role string) resp {
	return e.do("PUT", "/v2/mailboxes/"+mailbox+"/grants/accounts/"+a.id, owner, `{"role":"`+role+`"}`)
}

// testAccount is an account made in a test, with its first device.
type testAccount struct {
	id, username, loginKey, recoveryKey string
	key, device                         string // the first device's key and id
}

// solvePow finds a counter meeting the challenge, as the app does.
func solvePow(challenge string, bits int) string {
	c, _ := decode(challenge, 16)
	counter := make([]byte, 8)
	for i := uint64(0); ; i++ {
		binary.BigEndian.PutUint64(counter, i)
		if powOK(c, counter, bits) {
			return encode(counter)
		}
	}
}

func deviceJSON(id, key, name string) string {
	return fmt.Sprintf(`{"id":%q,"keyHash":%q,"name":%q,"platform":"android"}`, id, hashOf(key), name)
}

// createAccountBody does the proof of work and returns the body for POST /v2/accounts.
func (e *testEnv) createAccountBody(a *testAccount) string {
	e.t.Helper()
	ch := e.do("GET", "/v2/accounts/challenge", "", nil)
	expect(e.t, 200, ch)
	c := ch.json(e.t)
	return fmt.Sprintf(`{"username":%q,"challenge":%q,"counter":%q,"loginKeyHash":%q,"recoveryKeyHash":%q,`+
		`"wrappedByPassword":%q,"wrappedByRecovery":%q,"keyring":%q,"device":%s}`,
		a.username, c["challenge"], solvePow(c["challenge"].(string), int(c["bits"].(float64))),
		hashOf(a.loginKey), hashOf(a.recoveryKey), encode(randomBytes(60)), encode(randomBytes(60)),
		encode(randomBytes(500)), deviceJSON(a.device, a.key, "Pixel 8"))
}

// newAccount creates an account with a random password and its first device.
func (e *testEnv) newAccount(username string) *testAccount {
	e.t.Helper()
	a := &testAccount{username: username, loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
	r := e.do("POST", "/v2/accounts", "", e.createAccountBody(a))
	expect(e.t, 201, r)
	a.id = r.json(e.t)["accountId"].(string)
	return a
}

// signIn signs a new device into the account with the password and returns its key and id.
func (e *testEnv) signIn(a *testAccount) (key, device string) {
	e.t.Helper()
	key, device = newKey(), newReader()
	r := e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"loginKey":%q,"device":%s}`,
		a.username, a.loginKey, deviceJSON(device, key, "Tablet")))
	expect(e.t, 201, r)
	return key, device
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
