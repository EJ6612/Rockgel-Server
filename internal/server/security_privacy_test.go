// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests that the server says no more than it must: in its log, in its errors, about addresses, and once something
// is deleted.

// logBuffer collects the server's log.
type logBuffer struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *logBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.text.String() }

// keepLog serves with a new server whose log is kept, as the program writes it, on the same database.
func (e *testEnv) keepLog(cfg Config) *logBuffer {
	e.t.Helper()
	log := &logBuffer{}
	s := New(e.pool, generous(cfg), e.clock.Now, NewRateLimiter(1<<30, e.clock.Now), slog.New(slog.NewTextHandler(log, nil)))
	ts := httptest.NewServer(s.Handler())
	e.t.Cleanup(ts.Close)
	e.url, e.srv = ts.URL, s
	return log
}

// Whatever is asked of the server, its log has the method, the shape of the path and the status, and nothing about
// who asked or what for (R11.9e).
func TestLogSaysNothingAboutAnyone(t *testing.T) {
	const phone, home = "203.0.113.77", "2001:db8:77::1"
	e := newEnv(t, 0)
	log := e.keepLog(Config{MaxBackupTransfers: 4, ClientIPHeader: "X-Real-IP", FailedSignInsPerHour: 3})
	w := e.newWorld()
	headers := []string{"X-Real-IP", phone, "X-Forwarded-For", home, "User-Agent", "Rockgel/9.9 (Janes-Pixel)", "Referer", "https://example.org/from-here",
		portalHeader, "1"}
	routes := w.routes()
	last := func(r apiRoute) int { // what ends something goes after what uses it
		switch {
		case r.pattern == "DELETE /v2/account" || r.pattern == "DELETE /v2/sessions/self" || r.pattern == "DELETE /account/session":
			return 2
		case r.method() == "DELETE":
			return 1
		}
		return 0
	}
	slices.SortStableFunc(routes, func(a, b apiRoute) int { return last(a) - last(b) })
	accepted := 0
	for _, key := range []string{newKey(), w.stranger.key, w.viewer, w.partner.key} { // refused, then accepted
		if key == w.partner.key {
			headers = append(headers, "Cookie", sessionCookie+"="+w.session)
		}
		for _, r := range routes {
			r.path += "?note=" + w.partner.username + "&token=" + w.invite
			if got := e.request(r, key, headers...); key == w.partner.key && got.status < 400 {
				accepted++
			}
		}
	}
	if accepted < len(routes)*2/3 {
		t.Fatalf("only %d of the partner's %d requests were accepted", accepted, len(routes))
	}
	for i := 0; i < 5; i++ { // up to and past a limit
		e.do("POST", "/v2/sessions", "", signInBody(w.vendor.username, newKey(), newKey()), headers...)
	}
	eventually(t, "the last request is logged", func() bool { return strings.Contains(log.String(), "status=429") })
	text := log.String()
	line := regexp.MustCompile(`^time=\S+ level=INFO msg=request method=[A-Z]+ path=(/[a-zA-Z0-9._*-]*)+ status=[1-5]\d\d$`)
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) < 4*len(routes) {
		t.Fatalf("%d lines", len(lines))
	}
	for _, l := range lines {
		if !line.MatchString(l) {
			t.Errorf("a line of another form: %s", l)
		}
	}
	for what, secret := range map[string]string{"an address": phone, "a claimed address": home, "the connection's address": "127.0.0.1", "a username": w.partner.username,
		"another username": w.vendor.username, "a device's name": "Pixel", "the browser": "Rockgel/9.9", "the page before": "from-here", "the query": "note=",
		"a key": w.partner.key, "a key's hash": hashOf(w.viewer), "an account's id": w.partner.id, "another account's id": w.coordinator.id, "a device's id": w.tabletID,
		"a mailbox's id": w.group, "a reader's id": w.reader, "a backup's id": w.backup, "an invite's token": w.invite, "a waiting sign-in's token": w.approval,
		"a waiting browser's token": w.portalApproval, "an approval's id": w.approvalID, "a portal session": w.session, "a login key": w.partner.loginKey} {
		if strings.Contains(text, secret) {
			t.Errorf("the log has %s", what)
		}
	}
}

// A request can't write lines of its own into the log.
func TestLogLinesCantBeForged(t *testing.T) {
	e := newEnv(t, 0)
	log := e.keepLog(Config{MaxBackupTransfers: 4})
	forged := []string{"%0Atime=2027 level=ERROR msg=x", "%0d%0aroot", "a%20status=200", "%22%0A", "%1b%5b2J", "%e2%80%a8x", "%00", "msg=x", "%22", "%5c"}
	for _, f := range forged {
		e.direct("GET", "/"+f, "", nil)
		e.direct("GET", "/v2/"+f, "", nil)
	}
	eventually(t, "every request is logged", func() bool { return strings.Count(log.String(), "\n") >= 2*len(forged) })
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 2*len(forged) {
		t.Errorf("%d lines for %d requests", len(lines), 2*len(forged))
	}
	for _, l := range lines {
		if !regexp.MustCompile(`^time=\S+ level=INFO msg=request method=GET path=("([^"\\]|\\.)*"|[^\s"=]+) status=[34]\d\d$`).MatchString(l) {
			t.Errorf("a line of another form: %s", l)
		}
		if strings.ContainsFunc(l, func(r rune) bool { return r < ' ' || r == 0x7f || r == 0x2028 }) {
			t.Errorf("a control character in %q", l)
		}
	}
}

// When something goes wrong inside, neither the answer nor the log says what, since the message could quote a
// request or the database.
func TestInternalErrorsSayNothing(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	log := e.keepLog(Config{MaxBackupTransfers: 4})
	secret := "relation secret_table, password hunter2, key " + a.key
	for what, h := range map[string]handler{
		"an error":        func(http.ResponseWriter, *http.Request) error { return errors.New(secret) },
		"a wrapped error": func(http.ResponseWriter, *http.Request) error { return fmt.Errorf("a: %w", errors.New(secret)) },
		"a panic":         func(http.ResponseWriter, *http.Request) error { panic(secret) },
		"a panic with an error": func(http.ResponseWriter, *http.Request) error {
			panic(errors.New(secret))
		},
		"a nil map": func(http.ResponseWriter, *http.Request) error { var m map[string]int; m[secret] = 1; return nil },
	} {
		rec := httptest.NewRecorder()
		e.srv.logRequests(e.srv.wrap(h)).ServeHTTP(rec, httptest.NewRequest("GET", "/v2/account", nil))
		if rec.Code != 500 || rec.Body.String() != `{"error":"internal error"}`+"\n" {
			t.Errorf("%s answers %d %s", what, rec.Code, rec.Body)
		}
	}
	// A real one: the database is gone.
	gone, err := Connect(t.Context(), Config{DatabaseURL: os.Getenv("ROCKGEL_TEST_DATABASE_URL"), DBPoolSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	e.srv.pool = gone
	cookie := newID()
	for _, r := range []resp{
		e.do("GET", "/v2/account", a.key, nil),
		e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey())),
		e.mailbox(a.key, newID(), "group"),
		e.portalDo("GET", "/account/api/account", cookie, nil),
	} {
		if r.status != 500 || string(r.body) != `{"error":"internal error"}`+"\n" {
			t.Errorf("without its database the server answers %d %s", r.status, r.body)
		}
	}
	eventually(t, "the errors are logged", func() bool { return strings.Count(log.String(), "msg=request ") == 9 })
	for _, bad := range []string{"secret", "hunter2", "closed", "postgres", a.key, a.username, "goroutine", ".go:"} {
		if strings.Contains(log.String(), bad) {
			t.Errorf("the log has %q:\n%s", bad, log)
		}
	}
	if !strings.Contains(log.String(), "level=ERROR msg=\"request failed\" type=") || !strings.Contains(log.String(), "level=ERROR msg=panic type=") {
		t.Errorf("the errors aren't in the log:\n%s", log)
	}
}

// An answer can't be told apart by who asks, where that would say which usernames, invites or sign-ins exist.
func TestRefusalsLookAlike(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	used, cancelled, expired := newID(), newID(), newID()
	p := w.partner.key
	for _, token := range []string{used, cancelled, expired} {
		expect(t, 201, e.do("POST", "/v2/invites", p, `{"token":"`+token+`"}`))
	}
	expect(t, 202, e.do("POST", "/v2/invites/"+used+"/request", "", []byte("hi")))
	expect(t, 204, e.do("POST", "/v2/invites/"+used+"/approve", p, []byte("in")))
	expect(t, 200, e.do("GET", "/v2/invites/"+used+"/response", "", nil))
	expect(t, 204, e.do("DELETE", "/v2/invites/"+used+"/response", "", nil))
	expect(t, 204, e.do("DELETE", "/v2/invites/"+cancelled, p, nil))
	if _, err := e.pool.Exec(t.Context(), "UPDATE invites SET expires_at = $1 WHERE token_hash = $2", e.clock.Now(), sum256(mustDecode(t, expired))); err != nil {
		t.Fatal(err)
	}
	same := func(what string, answers ...resp) {
		t.Helper()
		for _, r := range answers {
			r.header.Del("Date")
			first := answers[0]
			if r.status != first.status || !bytes.Equal(r.body, first.body) || fmt.Sprint(r.header) != fmt.Sprint(first.header) {
				t.Errorf("%s: %d %s %v, and %d %s %v", what, first.status, first.body, first.header, r.status, r.body, r.header)
			}
		}
	}
	for _, call := range []struct{ method, path string }{{"POST", "/request"}, {"GET", "/response"}, {"DELETE", "/response"}} {
		var answers []resp
		for _, token := range []string{newID(), used, cancelled, expired, "nonsense"} {
			var body any
			if call.method == "POST" {
				body = []byte("hi")
			}
			answers = append(answers, e.do(call.method, "/v2/invites/"+token+call.path, "", body))
		}
		expect(t, 410, answers[0])
		same("an invite's "+call.path, answers...)
	}
	same("a sign-in", e.do("POST", "/v2/sessions", "", signInBody(w.partner.username, newKey(), newKey())),
		e.do("POST", "/v2/sessions", "", signInBody("NoSuchPerson", newKey(), newKey())),
		e.do("POST", "/v2/sessions", "", signInBody("not a username!", newKey(), newKey())),
		e.do("POST", "/v2/sessions", "", signInBody(w.partner.username, "malformed", newKey())),
		e.do("POST", "/v2/sessions", "", recoveryBody(w.partner, newKey())),
		e.do("POST", "/v2/sessions", "", recoveryBody(&testAccount{username: "NoSuchPerson"}, newKey())))
	same("a portal sign-in", e.portalDo("POST", "/account/session", "", portalSignInBody(&testAccount{username: w.partner.username, loginKey: newKey()})),
		e.portalDo("POST", "/account/session", "", portalSignInBody(&testAccount{username: "NoSuchPerson", loginKey: newKey()})))
	same("a waiting sign-in", e.do("GET", "/v2/sessions/"+newID(), "", nil), e.do("GET", "/v2/sessions/nonsense", "", nil))
	same("a key", e.do("GET", "/v2/account", newKey(), nil), e.do("GET", "/v2/account", "nonsense", nil), e.do("GET", "/v2/account", "", nil))
	same("a device to sign out", e.do("DELETE", "/v2/account/devices/"+w.stranger.device, p, proofBody(w.partner)),
		e.do("DELETE", "/v2/account/devices/"+newReader(), p, proofBody(w.partner)), e.do("DELETE", "/v2/account/devices/nonsense", p, proofBody(w.partner)))
	same("an approval", e.do("POST", "/v2/account/approvals/"+w.approvalID, w.stranger.key, `{"approve":true}`),
		e.do("POST", "/v2/account/approvals/"+newReader(), w.stranger.key, `{"approve":true}`))
}

func mustDecode(t *testing.T, text string) []byte {
	t.Helper()
	b, ok := decode(text, 32)
	if !ok {
		t.Fatalf("%q", text)
	}
	return b
}

// The address that counts is the one the proxy gives, in the one header it was told to use, or else the
// connection's: never one the client claims.
func TestClientAddress(t *testing.T) {
	const conn = "192.0.2.10:4711"
	for _, c := range []struct {
		configured string
		headers    map[string][]string
		want       string
	}{
		{"", nil, "192.0.2.10"},
		{"", map[string][]string{"X-Real-IP": {"203.0.113.1"}, "X-Forwarded-For": {"203.0.113.2"}, "Forwarded": {"for=203.0.113.3"},
			"True-Client-IP": {"203.0.113.4"}, "CF-Connecting-IP": {"203.0.113.5"}}, "192.0.2.10"},
		{"X-Real-IP", map[string][]string{"X-Real-IP": {"203.0.113.1"}, "X-Forwarded-For": {"203.0.113.2"}}, "203.0.113.1"},
		{"X-Real-IP", map[string][]string{"X-Forwarded-For": {"203.0.113.2"}}, "192.0.2.10"},
		{"X-Real-IP", map[string][]string{"X-Real-IP": {" 203.0.113.1 "}}, "203.0.113.1"},
		{"X-Real-IP", map[string][]string{"X-Real-IP": {"2001:DB8:0:0::1"}}, "2001:db8::1"},    // one spelling
		{"X-Real-IP", map[string][]string{"X-Real-IP": {"::ffff:203.0.113.1"}}, "203.0.113.1"}, // the same IPv4 address
		{"X-Real-IP", map[string][]string{"X-Real-IP": {"203.0.113.1:80"}}, "192.0.2.10"},      // not an address: never kept as it is
		{"X-Real-IP", map[string][]string{"X-Real-IP": {"localhost"}}, "192.0.2.10"},
		{"X-Real-IP", map[string][]string{"X-Real-IP": {"' OR 1=1"}}, "192.0.2.10"},
		{"X-Real-IP", map[string][]string{"X-Real-IP": {"203.0.113.1<script>"}}, "192.0.2.10"},
		{"X-Real-IP", map[string][]string{"X-Real-IP": {"0313.0.0161.1"}}, "192.0.2.10"},
		{"X-Real-IP", map[string][]string{"X-Real-IP": {strings.Repeat("1", 10_000)}}, "192.0.2.10"},
		{"X-Real-IP", map[string][]string{"X-Real-IP": {""}}, "192.0.2.10"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = conn
		for name, values := range c.headers {
			for _, v := range values {
				r.Header.Add(name, v)
			}
		}
		if got := (&Server{ipHeader: c.configured}).clientIP(r); got != c.want {
			t.Errorf("with %q configured, %.200q gives %.100q, want %q", c.configured, fmt.Sprint(c.headers), got, c.want)
		}
	}
}

// Claiming another address each time doesn't get round the limits by address, or into the sign-in history.
func TestClaimedAddressesDontCount(t *testing.T) {
	e := startEnv(t, 0, Config{MaxBackupTransfers: 4, PowBits: testPowBits, LoginPepper: testPepper})
	a := e.newAccount("JaneDoe88")
	claim := func(i int) []string {
		ip := fmt.Sprintf("203.0.113.%d", i)
		return []string{"X-Real-IP", ip, "X-Forwarded-For", ip, "Forwarded", "for=" + ip, "True-Client-IP", ip, "CF-Connecting-IP", ip, "X-Client-IP", ip}
	}
	made := 1
	for i := 0; i < AccountsPerIPHour+3; i++ {
		n := &testAccount{username: fmt.Sprintf("Bulk%d", i), loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
		r := e.do("POST", "/v2/accounts", "", e.createAccountBody(n), claim(i)...)
		if r.status == 201 {
			made++
		} else {
			expect(t, 429, r)
		}
	}
	if made != AccountsPerIPHour {
		t.Errorf("%d accounts from one address, want %d", made, AccountsPerIPHour)
	}
	e.clock.Advance(time.Minute)
	checked := 0
	for i := 0; i < FailedSignInsPerHour+5; i++ {
		if r := e.do("POST", "/v2/sessions", "", signInBody(a.username, newKey(), newKey()), claim(i)...); r.status == 401 {
			checked++
		}
	}
	if checked != FailedSignInsPerHour {
		t.Errorf("%d guesses from one address, want %d", checked, FailedSignInsPerHour)
	}
	for _, s := range e.do("GET", "/v2/account", a.key, nil).json(t)["signIns"].([]any) {
		if ip := s.(map[string]any)["ip"]; ip != "127.0.0.1" {
			t.Errorf("the history has %v", ip)
		}
	}
}

// After an account is deleted, nothing in any table says it was ever there (R12.7b), and everyone else's data is as
// it was.
func TestNothingRemainsOfADeletedAccount(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, ClientIPHeader: "X-Real-IP"})
	w := e.newWorld()
	// The coordinator leaves traces wherever one can: devices, history, sessions, readers, invites, approvals.
	c := w.coordinator
	const where = "203.0.113.99"
	r := e.do("POST", "/account/session", "", portalSignInBody(c), portalHeader, "1", "X-Real-IP", where)
	expect(t, 201, r)
	tablet := newKey()
	tabletID := newReader()
	expect(t, 201, e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"loginKey":%q,"device":%s}`, c.username, c.loginKey,
		deviceJSON(tabletID, tablet, "Coords-iPad")), "X-Real-IP", where))
	token, reader, ownGroup, ownVendor, inbox, sendKey, guest := newID(), newReader(), newID(), newID(), newID(), newKey(), newKey()
	expect(t, 201, e.do("POST", "/v2/invites", tablet, `{"token":"`+token+`"}`))
	expect(t, 202, e.do("POST", "/v2/invites/"+token+"/request", "", []byte("a request to the coordinator")))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+w.group+"/readers/"+reader, tablet, nil))
	expect(t, 201, e.mailbox(c.key, ownGroup, "group"))
	expect(t, 204, e.grantKey(c.key, ownGroup, guest, "reader"))
	expect(t, 200, e.putCloud(c.key, ownGroup, 0, []byte("another plan")))
	expect(t, 201, e.mailbox(c.key, ownVendor, "vendor"))
	expect(t, 204, e.grantAccount(c.key, ownVendor, w.vendor, "reader"))
	expect(t, 201, e.send(c.key, ownVendor, []byte("for the vendor")))
	expect(t, 201, e.mailbox(c.key, inbox, "inbox"))
	expect(t, 204, e.grantKey(c.key, inbox, sendKey, "sender"))
	e.waitingSignIn(c)

	traces := map[string]string{"its username": strings.ToLower(c.username), "where it signed in": where, "a device's name": "coords-ipad",
		"the join request it got": hex.EncodeToString([]byte("a request to the coordinator")), "a message it sent": hex.EncodeToString([]byte("for the vendor"))}
	for what, text := range map[string]string{"its id": c.id, "its first device": c.device, "its tablet": tabletID, "its key's hash": hashOf(c.key),
		"its tablet's key's hash": hashOf(tablet), "its invite's hash": hashOf(token), "its reader": reader, "its group": ownGroup, "its vendor mailbox": ownVendor,
		"its inbox": inbox, "its inbox's send key's hash": hashOf(sendKey), "its viewer's key's hash": hashOf(guest)} {
		b, err := decodeAny(text)
		if err != nil {
			t.Fatal(err)
		}
		traces[what] = hex.EncodeToString(b)
	}
	find := func() (found []string) {
		for table, rows := range e.snapshot() {
			for what, trace := range traces {
				if strings.Contains(strings.ToLower(rows), trace) {
					found = append(found, what+" in "+table)
				}
			}
		}
		return found
	}
	if n := len(find()); n < len(traces) { // or the search would find nothing whatever was left
		t.Fatalf("only %d traces before: %v", n, find())
	}
	objects := e.count("pg_largeobject_metadata")
	expect(t, 204, e.do("DELETE", "/v2/account", c.key, proofBody(c)))
	for _, f := range find() {
		t.Errorf("after deleting the account: %s", f)
	}
	if n := e.count("pg_largeobject_metadata"); n != objects-1 {
		t.Errorf("%d large objects, want %d", n, objects-1)
	}
	// The team carries on.
	expect(t, 200, e.getCloud(w.viewer, w.group))
	expect(t, 200, e.do("GET", "/v2/mailboxes/"+w.vendorBox+"/messages", w.vendor.key, nil))
	if got := e.do("GET", "/v2/mailboxes/"+w.group+"/members", w.partner.key, nil); strings.Contains(string(got.body), c.username) {
		t.Errorf("the team still lists it: %s", got.body)
	}

	// With everybody gone there is nothing left at all.
	for _, a := range []*testAccount{w.partner, w.vendor, w.stranger} {
		expect(t, 204, e.do("DELETE", "/v2/account", a.key, proofBody(a)))
	}
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+w.inbox, w.viewer, nil))
	for table, rows := range e.snapshot() {
		if rows != "" && rows != "0" && table != "schema_version" && table != "server_settings" {
			t.Errorf("%s still has %s", table, rows)
		}
	}
}

// What the clean-up is there to forget is gone from the database, not only from the answers.
func TestCleanupForgetsPeople(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	expect(t, 204, e.do("POST", "/v2/invites/"+w.invite+"/approve", w.partner.key, []byte("welcome")))
	expect(t, 200, e.do("GET", "/v2/invites/"+w.invite+"/response", "", nil))
	for _, step := range []struct {
		after time.Duration
		gone  []string
	}{
		{ApprovalTTL, []string{"approvals"}},
		{PortalIdle, []string{"portal_sessions"}},
		{ApprovalPickupTime, []string{"invites WHERE approval IS NOT NULL"}},
		{InviteTTL, []string{"invites"}},
		{SignInHistory + time.Second, []string{"sign_ins", "messages"}},
	} {
		for _, table := range step.gone {
			if e.count(table) == 0 {
				t.Fatalf("%s was already empty", table)
			}
		}
		e.clock.Advance(step.after)
		if _, err := Cleanup(context.Background(), e.pool, e.clock.Now()); err != nil {
			t.Fatal(err)
		}
		for _, table := range step.gone {
			if n := e.count(table); n != 0 {
				t.Errorf("%s has %d rows %s later", table, n, step.after)
			}
		}
	}
}

// A slow client can't hold a connection for ever: every request gets a time limit, and the long one for team cloud
// copies only once its key has been checked and it has a transfer slot.
func TestEveryRequestHasATimeLimit(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	serve := func(r apiRoute, key string) *deadlines {
		rec := &deadlines{ResponseRecorder: httptest.NewRecorder()}
		req := httptest.NewRequest(r.method(), r.path, strings.NewReader(bodyText(r.body)))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		for i := 0; i < len(r.headers); i += 2 {
			req.Header.Set(r.headers[i], r.headers[i+1])
		}
		e.srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	for _, r := range w.routes() {
		rec := serve(r, newKey())
		if len(rec.read) != 1 || len(rec.write) != 1 || rec.read[0] > readTime || rec.read[0] < readTime-time.Minute/2 || rec.write[0] > writeTime {
			t.Errorf("%s from a stranger: time to read %v, to write %v", r.pattern, rec.read, rec.write)
		}
	}
	if len(serve(apiRoute{pattern: "GET /x", path: "/v2/mailboxes/" + w.group + "/cloud"}, w.viewer).read) != 2 {
		t.Error("a team cloud copy has no longer limit")
	}
}

func bodyText(body any) string {
	switch b := body.(type) {
	case string:
		return b
	case []byte:
		return string(b)
	}
	return ""
}

// deadlines is a response that remembers the time limits set on it, from when they were set.
type deadlines struct {
	*httptest.ResponseRecorder
	read, write []time.Duration
}

func (d *deadlines) SetReadDeadline(at time.Time) error {
	d.read = append(d.read, time.Until(at))
	return nil
}
func (d *deadlines) SetWriteDeadline(at time.Time) error {
	d.write = append(d.write, time.Until(at))
	return nil
}
