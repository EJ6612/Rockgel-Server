// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Tests of who may do what: every route against every kind of stranger, every role against every action, and one
// account or team against another's data. A refused request must also change nothing, so these compare the whole
// database before and after.

// snapshot is every row of every table as text, by table. Tables are read from the database, so a new one is
// included by itself.
func (e *testEnv) snapshot() map[string]string {
	e.t.Helper()
	rows, err := e.pool.Query(e.t.Context(), "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
	if err != nil {
		e.t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		_ = rows.Scan(&name)
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil || len(tables) < 10 {
		e.t.Fatalf("tables %v: %v", tables, err)
	}
	all := map[string]string{}
	for _, name := range tables {
		var text string
		if err := e.pool.QueryRow(e.t.Context(),
			`SELECT coalesce(string_agg(t::text, E'\n' ORDER BY t::text), '') FROM "`+name+`" t`).Scan(&text); err != nil {
			e.t.Fatal(err)
		}
		all[name] = text
	}
	all["large objects"] = fmt.Sprint(e.count("pg_largeobject_metadata"))
	return all
}

// wantUnchanged checks that nothing in the database has changed since before.
func (e *testEnv) wantUnchanged(what string, before map[string]string) {
	e.t.Helper()
	after := e.snapshot()
	only := func(a, b string) []string { // the rows of a that aren't in b
		rows := strings.Split(b, "\n")
		return slices.DeleteFunc(strings.Split(a, "\n"), func(row string) bool { return slices.Contains(rows, row) })
	}
	for table := range before {
		if before[table] != after[table] {
			e.t.Errorf("%s changed %s\nfrom: %q\nto:   %q", what, table, only(before[table], after[table]), only(after[table], before[table]))
		}
	}
}

// world is a server with something of everything on it: a team with messages, a team cloud and its backup, a
// reader, an invite somebody has asked to join with, sign-ins waiting for approval and a web portal session.
type world struct {
	*testTeam
	reader               string // the viewer's, on the group mailbox
	backup               string // of the team cloud
	invite, openInvite   string // tokens of the partner's invites; invite has a join request
	approvalID, approval string // a device signing in to the partner's account
	portalApproval       string // a browser doing the same
	session              string // the partner's portal cookie
	tablet, tabletID     string // the partner's second device
	inbox, sendKey       string // the viewer's inbox and its send key
	stranger             *testAccount
	strangersGroup       string
}

func (e *testEnv) newWorld() *world {
	e.t.Helper()
	w := &world{testTeam: e.newTeam(), reader: newReader(), invite: newID(), openInvite: newID(), inbox: newID(),
		sendKey: newKey(), stranger: e.newAccount("Stranger"), strangersGroup: newID()}
	p := w.partner.key
	expect(e.t, 201, e.mailbox(w.stranger.key, w.strangersGroup, "group"))
	expect(e.t, 201, e.mailbox(w.viewer, w.inbox, "inbox"))
	expect(e.t, 204, e.grantKey(w.viewer, w.inbox, w.sendKey, "sender"))
	expect(e.t, 200, e.do("PUT", "/v2/mailboxes/"+w.group+"/readers/"+w.reader, w.viewer, nil))
	for _, box := range []string{w.group, w.vendorBox} {
		expect(e.t, 201, e.send(p, box, []byte("a message")))
	}
	expect(e.t, 201, e.send(w.sendKey, w.inbox, []byte("a new group secret")))
	expect(e.t, 200, e.putCloud(p, w.group, 0, []byte("the plan")))
	e.clock.Advance(24 * time.Hour)
	expect(e.t, 200, e.putCloud(p, w.group, 1, []byte("the plan, a day later")))
	list := e.do("GET", "/v2/mailboxes/"+w.group+"/cloud/backups", p, nil).json(e.t)["backups"].([]any)
	w.backup = list[0].(map[string]any)["id"].(string)
	for _, token := range []string{w.invite, w.openInvite} {
		expect(e.t, 201, e.do("POST", "/v2/invites", p, `{"token":"`+token+`"}`))
	}
	expect(e.t, 202, e.do("POST", "/v2/invites/"+w.invite+"/request", "", []byte("may I join?")))
	w.tablet, w.tabletID = e.signIn(w.partner)
	w.session = e.portalSignIn(w.partner)
	w.approval, w.approvalID = e.waitingSignIn(w.partner)
	r := e.portalDo("POST", "/account/session", "", portalSignInBody(w.partner))
	expect(e.t, 202, r)
	w.portalApproval = r.json(e.t)["approval"].(string)
	return w
}

// waitingSignIn turns on approvals for a and starts signing in a new device. It returns the token the new device
// waits with and the id the signed-in devices answer.
func (e *testEnv) waitingSignIn(a *testAccount) (token, id string) {
	e.t.Helper()
	expect(e.t, 204, e.do("PUT", "/v2/account/settings", a.key, `{"requireApproval":true}`))
	r := e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey()))
	expect(e.t, 202, r)
	list := e.do("GET", "/v2/account/approvals", a.key, nil).json(e.t)["approvals"].([]any)
	return r.json(e.t)["approval"].(string), list[len(list)-1].(map[string]any)["id"].(string)
}

func portalSignInBody(a *testAccount) string {
	return fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey)
}

func proofBody(a *testAccount) string { return `{"currentLoginKey":"` + a.loginKey + `"}` }

// Who may use a route.
const (
	byAnyone       = "anyone"
	byAccount      = "an account's device" // Authorization: Bearer, and a plain key gets 403
	byMailboxKey   = "a key with a grant"  // Authorization: Bearer
	byToken        = "the token in the path"
	byPortal       = "a portal session"
	byPortalChange = "a portal session with the portal header and the password"
)

// apiRoute is one route with a request it would accept in a world.
type apiRoute struct {
	pattern string // exactly as in Handler or portalRoutes
	path    string
	by      string
	body    any
	headers []string
}

func (a apiRoute) method() string { return strings.Fields(a.pattern)[0] }

// routes is every route of the server. TestEveryRouteIsListed keeps it complete.
func (w *world) routes() []apiRoute {
	box := "/v2/mailboxes/" + w.group
	cloud := []string{"Rockgel-Cloud-Base", "2", "Rockgel-Cloud-Epoch", "1"}
	password := fmt.Sprintf(`{"currentLoginKey":%q,"newLoginKeyHash":%q,"wrappedByPassword":%q}`, w.partner.loginKey, hashOf(newKey()), encode(randomBytes(60)))
	recovery := fmt.Sprintf(`{"currentLoginKey":%q,"recoveryKeyHash":%q,"wrappedByRecovery":%q}`, w.partner.loginKey, hashOf(newKey()), encode(randomBytes(60)))
	return []apiRoute{
		{"GET /{$}", "/", byAnyone, nil, nil},
		{"GET /v2/info", "/v2/info", byAnyone, nil, nil},
		{"GET /join", "/join", byAnyone, nil, nil},
		{"GET /v2/accounts/challenge", "/v2/accounts/challenge", byAnyone, nil, nil},
		{"POST /v2/accounts", "/v2/accounts", byAnyone, `{}`, nil},
		{"POST /v2/sessions", "/v2/sessions", byAnyone, `{}`, nil},
		{"GET /v2/sessions/{approval}", "/v2/sessions/" + w.approval, byToken, nil, nil},
		{"DELETE /v2/sessions/self", "/v2/sessions/self", byAccount, nil, nil},

		{"GET /v2/account", "/v2/account", byAccount, nil, nil},
		{"DELETE /v2/account", "/v2/account", byAccount, proofBody(w.partner), nil},
		{"GET /v2/account/keyring", "/v2/account/keyring", byAccount, nil, nil},
		{"PUT /v2/account/keyring", "/v2/account/keyring", byAccount, `{"keyring":"AAAA","baseVersion":1}`, nil},
		{"PUT /v2/account/password", "/v2/account/password", byAccount, password, nil},
		{"PUT /v2/account/recovery", "/v2/account/recovery", byAccount, recovery, nil},
		{"PUT /v2/account/settings", "/v2/account/settings", byAccount, `{"requireApproval":false,"currentLoginKey":"` + w.partner.loginKey + `"}`, nil},
		{"PUT /v2/account/devices/self", "/v2/account/devices/self", byAccount, `{"name":"New name"}`, nil},
		{"DELETE /v2/account/devices/{id}", "/v2/account/devices/" + w.tabletID, byAccount, proofBody(w.partner), nil},
		{"GET /v2/account/approvals", "/v2/account/approvals", byAccount, nil, nil},
		{"POST /v2/account/approvals/{id}", "/v2/account/approvals/" + w.approvalID, byAccount, `{"approve":true}`, nil},

		{"PUT /v2/mailboxes/{mailbox}", "/v2/mailboxes/" + newID(), byAccount, `{"kind":"group"}`, nil},
		{"DELETE /v2/mailboxes/{mailbox}", box, byMailboxKey, nil, nil},
		{"GET /v2/mailboxes/{mailbox}/members", box + "/members", byMailboxKey, nil, nil},
		{"PUT /v2/mailboxes/{mailbox}/grants/accounts/{accountId}", box + "/grants/accounts/" + w.coordinator.id, byMailboxKey, `{"role":"owner"}`, nil},
		{"DELETE /v2/mailboxes/{mailbox}/grants/accounts/{accountId}", box + "/grants/accounts/" + w.coordinator.id, byMailboxKey, nil, nil},
		{"PUT /v2/mailboxes/{mailbox}/grants/keys/{keyHash}", box + "/grants/keys/" + hashOf(newKey()), byMailboxKey, `{"role":"reader"}`, nil},
		{"DELETE /v2/mailboxes/{mailbox}/grants/keys/{keyHash}", box + "/grants/keys/" + hashOf(w.viewer), byMailboxKey, nil, nil},
		{"PUT /v2/mailboxes/{mailbox}/readers/{reader}", box + "/readers/" + newReader(), byMailboxKey, nil, nil},
		{"DELETE /v2/mailboxes/{mailbox}/readers/{reader}", box + "/readers/" + w.reader, byMailboxKey, nil, nil},
		{"POST /v2/mailboxes/{mailbox}/messages", box + "/messages", byMailboxKey, []byte("hello"), nil},
		{"GET /v2/mailboxes/{mailbox}/messages", box + "/messages", byMailboxKey, nil, nil},
		{"POST /v2/mailboxes/{mailbox}/ack", box + "/ack", byMailboxKey, `{"reader":"` + w.reader + `","upTo":1}`, nil},
		{"GET /v2/mailboxes/{mailbox}/cloud", box + "/cloud", byMailboxKey, nil, nil},
		{"PUT /v2/mailboxes/{mailbox}/cloud", box + "/cloud", byMailboxKey, []byte("new plan"), cloud},
		{"GET /v2/mailboxes/{mailbox}/cloud/backups", box + "/cloud/backups", byMailboxKey, nil, nil},
		{"GET /v2/mailboxes/{mailbox}/cloud/backups/{id}", box + "/cloud/backups/" + w.backup, byMailboxKey, nil, nil},
		{"POST /v2/mailboxes/{mailbox}/cloud/restore", box + "/cloud/restore", byMailboxKey, []byte("old plan"), append(cloud, "Rockgel-Restore-From", w.backup)},
		{"POST /v2/mailboxes/{mailbox}/cloud/move", box + "/cloud/move", byMailboxKey, `{"from":"` + newID() + `"}`, nil},

		{"POST /v2/invites", "/v2/invites", byAccount, `{"token":"` + newID() + `"}`, nil},
		{"POST /v2/invites/{token}/request", "/v2/invites/" + w.openInvite + "/request", byToken, []byte("may I join?"), nil},
		{"GET /v2/invites/{token}/response", "/v2/invites/" + w.invite + "/response", byToken, nil, nil},
		{"DELETE /v2/invites/{token}/response", "/v2/invites/" + w.invite + "/response", byToken, nil, nil},
		{"GET /v2/invites/{token}", "/v2/invites/" + w.invite, byAccount, nil, nil},
		{"POST /v2/invites/{token}/approve", "/v2/invites/" + w.invite + "/approve", byAccount, []byte("welcome"), nil},
		{"POST /v2/invites/{token}/decline", "/v2/invites/" + w.invite + "/decline", byAccount, nil, nil},
		{"DELETE /v2/invites/{token}", "/v2/invites/" + w.invite, byAccount, nil, nil},

		{"GET /account", "/account", byAnyone, nil, nil},
		{"GET /account/teams", "/account/teams", byAnyone, nil, nil},
		{"GET /account/delete", "/account/delete", byAnyone, nil, nil},
		{"GET /privacy", "/privacy", byAnyone, nil, nil},
		{"GET /terms", "/terms", byAnyone, nil, nil},
		{"GET /account/assets/portal.css", "/account/assets/portal.css", byAnyone, nil, nil},
		{"GET /account/assets/portal.js", "/account/assets/portal.js", byAnyone, nil, nil},
		{"POST /account/session", "/account/session", byAnyone, `{}`, nil},
		{"GET /account/session/{approval}", "/account/session/" + w.portalApproval, byToken, nil, nil},
		{"DELETE /account/session", "/account/session", byAnyone, nil, nil}, // signing out twice is harmless
		{"GET /account/api/account", "/account/api/account", byPortal, nil, nil},
		{"GET /account/api/teams", "/account/api/teams", byPortal, nil, nil},
		{"DELETE /account/api/devices/{id}", "/account/api/devices/" + w.tabletID, byPortalChange, proofBody(w.partner), nil},
		{"DELETE /account/api/teams", "/account/api/teams", byPortalChange, proofBody(w.partner), nil},
		{"DELETE /account/api/account", "/account/api/account", byPortalChange, proofBody(w.partner), nil},
	}
}

// request sends the route's request with key as the bearer key, and more headers.
func (e *testEnv) request(r apiRoute, key string, headers ...string) resp {
	e.t.Helper()
	return e.do(r.method(), r.path, key, r.body, append(slices.Clone(r.headers), headers...)...)
}

// The tests below go through routes(), so a route missing from it would be tested by none of them.
func TestEveryRouteIsListed(t *testing.T) {
	inCode := map[string]bool{}
	for _, file := range []string{"http.go", "portal.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?m)^\s*route\("([A-Z]+ [^"]+)"`).FindAllStringSubmatch(string(src), -1) {
			inCode[m[1]] = true
		}
		// Every other way to add a route would get past the line above.
		if n := len(regexp.MustCompile(`\.(Handle|HandleFunc)\(`).FindAllString(string(src), -1)); file == "http.go" && n != 1 || file == "portal.go" && n != 0 {
			t.Errorf("%s adds routes in %d other ways", file, n)
		}
	}
	listed := map[string]bool{}
	for _, r := range (&world{testTeam: &testTeam{partner: &testAccount{}, coordinator: &testAccount{}}}).routes() {
		listed[r.pattern] = true
	}
	if len(inCode) < 50 {
		t.Fatalf("found only %d routes in the code", len(inCode))
	}
	for p := range inCode {
		if !listed[p] {
			t.Errorf("%q isn't in routes(): add it, with who may use it", p)
		}
	}
	for p := range listed {
		if !inCode[p] {
			t.Errorf("%q is in routes() but not in the code", p)
		}
	}
}

// Nobody without the right credential gets past any route that needs one, and trying changes nothing.
func TestEveryRouteRefusesStrangers(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	before := e.snapshot()
	padded := w.partner.key + "="
	badKeys := map[string]string{ // the Authorization header
		"no key":                       "",
		"an empty key":                 "Bearer ",
		"a key never seen":             "Bearer " + newKey(),
		"the key without Bearer":       w.partner.key,
		"the key as a password":        "Basic " + w.partner.key,
		"the key cut short":            "Bearer " + w.partner.key[:42],
		"the key and more":             "Bearer " + w.partner.key + "A",
		"the key with padding":         "Bearer " + padded,
		"two keys":                     "Bearer " + w.partner.key + " " + w.partner.key,
		"a list of keys":               "Bearer " + newKey() + "," + w.partner.key,
		"the account's id":             "Bearer " + w.partner.id,
		"the hash the server stores":   "Bearer " + hashOf(w.partner.key),
		"the login key":                "Bearer " + w.partner.loginKey,
		"the recovery login key":       "Bearer " + w.partner.recoveryKey,
		"an invite's token":            "Bearer " + w.invite,
		"a waiting sign-in's token":    "Bearer " + w.approval,
		"the portal session's token":   "Bearer " + w.session,
		"the group mailbox's id":       "Bearer " + w.group,
		"SQL":                          "Bearer ' OR '1'='1",
		"a very long key":              "Bearer " + strings.Repeat("A", 100_000),
		"32 zero bytes":                "Bearer " + encode(make([]byte, 32)),
		"the word null":                "Bearer null",
		"the key in the wrong charset": "Bearer " + strings.Repeat("+/", 21) + "A",
	}
	for _, r := range w.routes() {
		switch r.by {
		case byAccount, byMailboxKey:
			for what, auth := range badKeys {
				got := e.request(r, "", "Authorization", auth)
				if got.status != 401 {
					t.Errorf("%s with %s: %d %s", r.pattern, what, got.status, got.body)
				}
			}
			// A browser signed in to the portal isn't a device.
			if got := e.request(r, "", "Cookie", sessionCookie+"="+w.session, portalHeader, "1"); got.status != 401 {
				t.Errorf("%s with the portal's cookie: %d", r.pattern, got.status)
			}
			// The key counts only in its header, where it can't end up in a log or a link.
			at := r
			at.path += "?key=" + w.partner.key + "&access_token=" + w.partner.key + "&authorization=Bearer%20" + w.partner.key
			if got := e.request(at, ""); got.status != 401 {
				t.Errorf("%s with the key in the address: %d", r.pattern, got.status)
			}
			if r.by == byAccount {
				for what, key := range map[string]string{"a viewer's key": w.viewer, "an inbox send key": w.sendKey} {
					if got := e.request(r, key); got.status != 403 {
						t.Errorf("%s with %s: %d %s", r.pattern, what, got.status, got.body)
					}
				}
			}
		case byToken:
			for what, token := range map[string]string{"another token": newID(), "a short token": newReader(), "text": "undefined",
				"a device key": w.partner.key, "the hash the server stores": hashOf(regexp.MustCompile(`[\w-]{43}`).FindString(r.path))} {
				at := r
				at.path = regexp.MustCompile(`[\w-]{43}`).ReplaceAllString(r.path, token)
				if got := e.request(at, w.partner.key); got.status != 410 { // being signed in doesn't help
					t.Errorf("%s with %s: %d %s", r.pattern, what, got.status, got.body)
				}
			}
		case byPortal, byPortalChange:
			for what, cookie := range map[string]string{"no cookie": "", "an empty cookie": sessionCookie + "=",
				"a made-up cookie": sessionCookie + "=" + newID(), "text": sessionCookie + "=admin",
				"the hash the server stores":    sessionCookie + "=" + hashOf(w.session),
				"a device key":                  sessionCookie + "=" + w.partner.key,
				"the account's id":              sessionCookie + "=" + w.partner.id,
				"a waiting sign-in's token":     sessionCookie + "=" + w.portalApproval,
				"the cookie under another name": "rockgel_session=" + w.session,
				"the cookie under a third name": "__Secure-rockgel_session=" + w.session,
			} {
				h := []string{portalHeader, "1"}
				if cookie != "" {
					h = append(h, "Cookie", cookie)
				}
				if got := e.request(r, w.partner.key, h...); got.status != 401 { // a device key doesn't help
					t.Errorf("%s with %s: %d %s", r.pattern, what, got.status, got.body)
				}
			}
		}
		e.wantUnchanged("a refused "+r.pattern, before)
	}
}

// A method a path doesn't have is refused before anything looks at the request.
func TestOtherMethodsAreRefused(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	routes := w.routes()
	has := func(method, path string) bool {
		return slices.ContainsFunc(routes, func(r apiRoute) bool {
			pattern := strings.Fields(r.pattern)[1]
			match := "^" + regexp.MustCompile(`\{[a-zA-Z]+\}`).ReplaceAllString(strings.ReplaceAll(pattern, "{$}", ""), "[^/]+") + "$"
			return (r.method() == method || r.method() == "GET" && method == "HEAD") && regexp.MustCompile(match).MatchString(path)
		})
	}
	before := e.snapshot()
	for _, r := range routes {
		for _, method := range []string{"HEAD", "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND", "delete"} {
			if has(method, r.path) {
				continue
			}
			got := e.do(method, r.path, w.partner.key, r.body, "Cookie", sessionCookie+"="+w.session, portalHeader, "1",
				"X-HTTP-Method-Override", r.method(), "X-HTTP-Method", r.method())
			if got.status != 405 {
				t.Errorf("%s %s: %d", method, r.path, got.status)
			}
		}
	}
	e.wantUnchanged("a method that isn't there", before)
}

// Pages on other sites can neither read an answer nor get leave to send a request with a key or the portal's
// header: no answer has any CORS header. Only the portal's sign-in and sign-out set a cookie.
func TestOtherSitesGetNoAccess(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	for _, r := range w.routes() {
		preflight := e.do("OPTIONS", r.path, "", nil, "Origin", "https://evil.example", "Access-Control-Request-Method", r.method(),
			"Access-Control-Request-Headers", "authorization, rockgel-portal")
		if preflight.status < 400 {
			t.Errorf("a preflight for %s: %d", r.pattern, preflight.status)
		}
		if r.method() != "GET" {
			r.body = `{}` // enough for an answer, not for a change
		}
		for _, origin := range []string{"https://evil.example", "null"} {
			got := e.request(r, w.partner.key, "Origin", origin)
			for _, answer := range []resp{preflight, got} {
				for name := range answer.header {
					if strings.HasPrefix(name, "Access-Control-") || strings.HasPrefix(name, "Timing-Allow-") {
						t.Errorf("%s from %s has %s: %s", r.pattern, origin, name, answer.header.Get(name))
					}
				}
				if answer.header.Get("Set-Cookie") != "" {
					t.Errorf("%s sets a cookie: %s", r.pattern, answer.header.Get("Set-Cookie"))
				}
			}
		}
	}
}

// One team's mailboxes with a member in every role, for the table of roles below.
type cast struct {
	*testTeam
	inbox, sendKey string
	stranger       *testAccount // the owner of another team
	reader         string       // the coordinator's reader on the group
	backup         string
}

func (e *testEnv) newCast(n int) *cast {
	e.t.Helper()
	name := func(who string) *testAccount { return e.newAccount(fmt.Sprintf("%s_%d", who, n)) }
	c := &cast{testTeam: &testTeam{partner: name("Partner"), coordinator: name("Coord"), vendor: name("Vendor"), viewer: newKey(),
		group: newID(), vendorBox: newID()}, inbox: newID(), sendKey: newKey(), stranger: name("Stranger"), reader: newReader()}
	p := c.partner.key
	expect(e.t, 201, e.mailbox(p, c.group, "group"))
	expect(e.t, 204, e.grantAccount(p, c.group, c.coordinator, "writer"))
	expect(e.t, 204, e.grantKey(p, c.group, c.viewer, "reader"))
	expect(e.t, 201, e.mailbox(p, c.vendorBox, "vendor"))
	expect(e.t, 204, e.grantAccount(p, c.vendorBox, c.vendor, "reader"))
	expect(e.t, 201, e.mailbox(c.viewer, c.inbox, "inbox"))
	expect(e.t, 204, e.grantKey(c.viewer, c.inbox, c.sendKey, "sender"))
	expect(e.t, 201, e.mailbox(c.stranger.key, newID(), "group"))
	expect(e.t, 200, e.do("PUT", "/v2/mailboxes/"+c.group+"/readers/"+c.reader, c.coordinator.key, nil))
	expect(e.t, 200, e.putCloud(p, c.group, 0, []byte("the plan")))
	if _, err := e.pool.Exec(e.t.Context(), "UPDATE team_clouds SET updated_at = updated_at - interval '1 day' WHERE version = 1"); err != nil {
		e.t.Fatal(err)
	}
	expect(e.t, 200, e.putCloud(p, c.group, 1, []byte("the plan, changed")))
	list := e.do("GET", "/v2/mailboxes/"+c.group+"/cloud/backups", p, nil).json(e.t)["backups"].([]any)
	c.backup = list[0].(map[string]any)["id"].(string)
	return c
}

// Every action on every kind of mailbox, by everyone (docs/cloud-api.md, Mailboxes and Team cloud; R11.1, R11.7).
// Anything refused changes nothing at all.
func TestRolesAndActions(t *testing.T) {
	const no = 403 // no grant, or not with this role
	actions := []struct {
		name string
		do   func(e *testEnv, c *cast, box, key string) resp
		// What each role gets. Roles a kind doesn't have are left out.
		group, vendor, inbox map[string]int
	}{
		{"list the members", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("GET", "/v2/mailboxes/"+box+"/members", key, nil)
		}, map[string]int{"owner": 200, "writer": 200, "reader": 200}, map[string]int{"owner": 200, "reader": 200}, map[string]int{"owner": 200, "sender": no}},
		{"fetch", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("GET", "/v2/mailboxes/"+box+"/messages", key, nil)
		}, map[string]int{"owner": 200, "writer": 200, "reader": 200}, map[string]int{"owner": 200, "reader": 200}, map[string]int{"owner": 200, "sender": no}},
		{"send", func(e *testEnv, c *cast, box, key string) resp { return e.send(key, box, []byte("x")) },
			map[string]int{"owner": 201, "writer": 201, "reader": no}, map[string]int{"owner": 201, "reader": no}, map[string]int{"owner": 201, "sender": 201}},
		{"register its own reader", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+newReader(), key, nil)
		}, map[string]int{"owner": 200, "writer": 200, "reader": 200}, map[string]int{"owner": 200, "reader": 200}, map[string]int{"owner": 200, "sender": no}},
		{"register a reader for the partner's phone", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+newReader(), key,
				fmt.Sprintf(`{"accountId":%q,"deviceId":%q}`, c.partner.id, c.partner.device))
		}, map[string]int{"owner": 200, "writer": no, "reader": no}, map[string]int{"owner": 200, "reader": no}, map[string]int{"owner": 409, "sender": no}},
		{"acknowledge for the coordinator's phone", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("POST", "/v2/mailboxes/"+box+"/ack", key, `{"reader":"`+c.reader+`","upTo":99}`)
		}, map[string]int{"owner": 404, "writer": 204, "reader": 404}, map[string]int{"owner": 404, "reader": 404}, map[string]int{"owner": 404, "sender": no}},
		{"give an account a role", func(e *testEnv, c *cast, box, key string) resp {
			return e.grantAccount(key, box, c.stranger, "reader")
		}, map[string]int{"owner": 204, "writer": no, "reader": no}, map[string]int{"owner": 204, "reader": no}, map[string]int{"owner": 409, "sender": no}},
		{"make its own account an owner", func(e *testEnv, c *cast, box, key string) resp {
			own := c.stranger
			for _, a := range []*testAccount{c.partner, c.coordinator, c.vendor} {
				if a.key == key {
					own = a
				}
			}
			return e.grantAccount(key, box, own, "owner")
		}, map[string]int{"owner": 204, "writer": no, "reader": no}, map[string]int{"owner": 204, "reader": no}, map[string]int{"owner": 409, "sender": no}},
		{"let a key read", func(e *testEnv, c *cast, box, key string) resp {
			return e.grantKey(key, box, newKey(), "reader")
		}, map[string]int{"owner": 204, "writer": no, "reader": no}, map[string]int{"owner": 409, "reader": no}, map[string]int{"owner": 409, "sender": no}},
		{"let a key send", func(e *testEnv, c *cast, box, key string) resp {
			return e.grantKey(key, box, newKey(), "sender")
		}, map[string]int{"owner": 409, "writer": no, "reader": no}, map[string]int{"owner": 409, "reader": no}, map[string]int{"owner": 204, "sender": no}},
		{"make its own key an owner", func(e *testEnv, c *cast, box, key string) resp {
			return e.grantKey(key, box, key, "owner")
		}, map[string]int{"owner": 409, "writer": no, "reader": no}, map[string]int{"owner": 409, "reader": no}, map[string]int{"owner": 409, "sender": no}},
		{"read the team cloud", func(e *testEnv, c *cast, box, key string) resp { return e.getCloud(key, box) },
			map[string]int{"owner": 200, "writer": 200, "reader": 200}, map[string]int{"owner": 409, "reader": 409}, map[string]int{"owner": 409, "sender": no}},
		{"list the backups", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("GET", "/v2/mailboxes/"+box+"/cloud/backups", key, nil)
		}, map[string]int{"owner": 200, "writer": 200, "reader": 200}, map[string]int{"owner": 409, "reader": 409}, map[string]int{"owner": 409, "sender": no}},
		{"read a backup", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("GET", "/v2/mailboxes/"+box+"/cloud/backups/"+c.backup, key, nil)
		}, map[string]int{"owner": 200, "writer": 200, "reader": 200}, map[string]int{"owner": 409, "reader": 409}, map[string]int{"owner": 409, "sender": no}},
		{"update the team cloud", func(e *testEnv, c *cast, box, key string) resp {
			return e.putCloud(key, box, 2, []byte("another plan"))
		}, map[string]int{"owner": 200, "writer": 200, "reader": no}, map[string]int{"owner": 409, "reader": no}, map[string]int{"owner": 409, "sender": no}},
		{"restore a backup", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("POST", "/v2/mailboxes/"+box+"/cloud/restore", key, []byte("the old plan"), // after the update above
				"Rockgel-Cloud-Base", "3", "Rockgel-Cloud-Epoch", "1", "Rockgel-Restore-From", c.backup)
		}, map[string]int{"owner": 200, "writer": no, "reader": no}, map[string]int{"owner": 409, "reader": no}, map[string]int{"owner": 409, "sender": no}},
		{"move the backups away", func(e *testEnv, c *cast, box, key string) resp {
			to := newID()
			e.mailbox(key, to, "group") // only an account gets one
			return e.do("POST", "/v2/mailboxes/"+to+"/cloud/move", key, `{"from":"`+box+`"}`)
		}, map[string]int{"owner": 204, "writer": no, "reader": 404}, map[string]int{"owner": 409, "reader": no}, map[string]int{"owner": 404, "sender": 404}},
		{"remove a member", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("DELETE", "/v2/mailboxes/"+box+"/grants/accounts/"+c.vendor.id, key, nil)
		}, map[string]int{"owner": 204, "writer": no, "reader": no}, map[string]int{"owner": 204, "reader": no}, map[string]int{"owner": 204, "sender": no}},
		{"delete the mailbox", func(e *testEnv, c *cast, box, key string) resp {
			return e.do("DELETE", "/v2/mailboxes/"+box, key, nil)
		}, map[string]int{"owner": 204, "writer": no, "reader": no}, map[string]int{"owner": 204, "reader": no}, map[string]int{"owner": 204, "sender": no}},
	}
	people := []struct {
		name                 string
		key                  func(c *cast) string
		group, vendor, inbox string // the role on each mailbox, or "" for none
	}{
		{"a partner", func(c *cast) string { return c.partner.key }, "owner", "owner", ""},
		{"the coordinator", func(c *cast) string { return c.coordinator.key }, "writer", "", ""},
		{"a viewer", func(c *cast) string { return c.viewer }, "reader", "", "owner"},
		{"a vendor", func(c *cast) string { return c.vendor.key }, "", "reader", ""},
		{"an inbox send key", func(c *cast) string { return c.sendKey }, "", "", "sender"},
		{"another team's partner", func(c *cast) string { return c.stranger.key }, "", "", ""},
		{"a key never seen", func(*cast) string { return newKey() }, "unknown", "unknown", "unknown"},
	}
	e := newEnv(t, 0)
	n := 0
	for _, p := range people {
		for _, kind := range []string{"group", "vendor", "inbox"} {
			n++
			c := e.newCast(n)
			key := p.key(c)
			role := map[string]string{"group": p.group, "vendor": p.vendor, "inbox": p.inbox}[kind]
			box := map[string]string{"group": c.group, "vendor": c.vendorBox, "inbox": c.inbox}[kind]
			for _, a := range actions {
				var want int
				switch role {
				case "unknown":
					want = 401
				case "":
					want = no
				default:
					var ok bool
					if want, ok = map[string]map[string]int{"group": a.group, "vendor": a.vendor, "inbox": a.inbox}[kind][role]; !ok {
						t.Fatalf("no answer listed for %s on a %s mailbox as %s", a.name, kind, role)
					}
				}
				what := fmt.Sprintf("%s: %s on a %s mailbox", p.name, a.name, kind)
				moves := a.name == "move the backups away" // to a mailbox it makes first
				if moves && (p.name == "a viewer" || p.name == "an inbox send key") {
					want = 404 // only an account can make one
				}
				before := e.snapshot()
				got := a.do(e, c, box, key)
				if got.status != want {
					t.Errorf("%s: %d, want %d: %s", what, got.status, want, got.body)
				}
				if want >= 400 && !moves {
					e.wantUnchanged(what, before)
				}
			}
		}
	}
}

// Knowing the ids of another account's or team's things isn't enough to use them.
func TestOtherPeoplesThings(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	thief := w.stranger
	thiefSession := e.portalSignIn(thief)
	mine := w.strangersGroup
	expect(t, 200, e.putCloud(thief.key, mine, 0, []byte("the thief's own plan")))
	proof := proofBody(thief)
	cloud := []string{"Rockgel-Cloud-Base", "1", "Rockgel-Cloud-Epoch", "1", "Rockgel-Restore-From", w.backup}
	before := e.snapshot()
	for what, try := range map[string]struct {
		want int
		got  func() resp
	}{
		"sign out someone's device": {404, func() resp {
			return e.do("DELETE", "/v2/account/devices/"+w.partner.device, thief.key, proof)
		}},
		"sign out someone's device in the portal": {404, func() resp {
			return e.portalDo("DELETE", "/account/api/devices/"+w.partner.device, thiefSession, proof)
		}},
		"approve a sign-in to someone's account": {410, func() resp {
			return e.do("POST", "/v2/account/approvals/"+w.approvalID, thief.key, `{"approve":true}`)
		}},
		"decline a sign-in to someone's account": {410, func() resp {
			return e.do("POST", "/v2/account/approvals/"+w.approvalID, thief.key, `{"approve":false}`)
		}},
		"read someone's invite":    {403, func() resp { return e.do("GET", "/v2/invites/"+w.invite, thief.key, nil) }},
		"approve someone's invite": {403, func() resp { return e.do("POST", "/v2/invites/"+w.invite+"/approve", thief.key, []byte("in")) }},
		"decline someone's invite": {403, func() resp { return e.do("POST", "/v2/invites/"+w.invite+"/decline", thief.key, nil) }},
		"cancel someone's invite":  {403, func() resp { return e.do("DELETE", "/v2/invites/"+w.invite, thief.key, nil) }},
		"answer an invite from the inviter's other device": {403, func() resp {
			return e.do("POST", "/v2/invites/"+w.invite+"/approve", w.tablet, []byte("in"))
		}},
		"make an invite that exists": {409, func() resp {
			return e.do("POST", "/v2/invites", thief.key, `{"token":"`+w.invite+`"}`)
		}},
		"make a mailbox that exists":             {409, func() resp { return e.mailbox(thief.key, w.group, "group") }},
		"make a member's mailbox one of its own": {409, func() resp { return e.mailbox(w.coordinator.key, w.group, "group") }},
		"make a mailbox of another kind of it":   {409, func() resp { return e.mailbox(w.partner.key, w.group, "vendor") }},
		"read another team's backup through its own mailbox": {404, func() resp {
			return e.do("GET", "/v2/mailboxes/"+mine+"/cloud/backups/"+w.backup, thief.key, nil)
		}},
		"restore another team's backup into its own": {404, func() resp {
			return e.do("POST", "/v2/mailboxes/"+mine+"/cloud/restore", thief.key, []byte("x"), cloud...)
		}},
		"move another team's backups to its own": {403, func() resp {
			return e.do("POST", "/v2/mailboxes/"+mine+"/cloud/move", thief.key, `{"from":"`+w.group+`"}`)
		}},
		"move its own backups into another team's": {403, func() resp {
			return e.do("POST", "/v2/mailboxes/"+w.group+"/cloud/move", thief.key, `{"from":"`+mine+`"}`)
		}},
		"register a reader for someone who isn't a member": {409, func() resp {
			return e.do("PUT", "/v2/mailboxes/"+mine+"/readers/"+newReader(), thief.key,
				fmt.Sprintf(`{"accountId":%q,"deviceId":%q}`, w.partner.id, w.partner.device))
		}},
		"register a reader for a viewer of another team": {409, func() resp {
			return e.do("PUT", "/v2/mailboxes/"+mine+"/readers/"+newReader(), thief.key, `{"keyHash":"`+hashOf(w.viewer)+`"}`)
		}},
		"register a reader for someone's device under another account": {409, func() resp {
			return e.do("PUT", "/v2/mailboxes/"+mine+"/readers/"+newReader(), thief.key,
				fmt.Sprintf(`{"accountId":%q,"deviceId":%q}`, thief.id, w.partner.device))
		}},
		"give another account's device key a grant": {409, func() resp { return e.grantKey(thief.key, mine, w.partner.key, "reader") }},
		"make a member of an account that isn't there": {404, func() resp {
			return e.do("PUT", "/v2/mailboxes/"+mine+"/grants/accounts/"+newReader(), thief.key, `{"role":"reader"}`)
		}},
		"sign in on a device key someone uses": {409, func() resp {
			return e.do("POST", "/v2/sessions", "", signInBody(thief.username, thief.loginKey, w.partner.key))
		}},
		"sign in on a viewer's device key": {409, func() resp {
			return e.do("POST", "/v2/sessions", "", signInBody(thief.username, thief.loginKey, w.viewer))
		}},
	} {
		if r := try.got(); r.status != try.want {
			t.Errorf("%s: %d, want %d: %s", what, r.status, try.want, r.body)
		}
		e.wantUnchanged(what, before)
	}
	if list := e.do("GET", "/v2/account/approvals", thief.key, nil); string(bytes.TrimSpace(list.body)) != `{"approvals":[]}` {
		t.Errorf("the thief sees %s", list.body)
	}
	expect(t, 200, e.do("GET", "/v2/account", w.partner.key, nil))
}

// Ids are only unique within an account or a mailbox, since devices pick them: using someone else's must not touch
// theirs.
func TestSameIdsInDifferentPlaces(t *testing.T) {
	e := newEnv(t, 0)
	jane, thief := e.newAccount("JaneDoe88"), e.newAccount("Thief")
	key := newKey()
	expect(t, 201, e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"loginKey":%q,"device":%s}`,
		thief.username, thief.loginKey, deviceJSON(jane.device, key, "Same id")))) // replaces only the thief's own
	expect(t, 200, e.do("GET", "/v2/account", jane.key, nil))
	expect(t, 204, e.do("DELETE", "/v2/account/devices/"+jane.device, thief.key, proofBody(thief)))
	expect(t, 401, e.do("GET", "/v2/account", key, nil))
	expect(t, 200, e.do("GET", "/v2/account", jane.key, nil))

	box, theirs, reader := newID(), newID(), newReader()
	expect(t, 201, e.mailbox(jane.key, box, "group"))
	expect(t, 201, e.mailbox(thief.key, theirs, "group"))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+reader, jane.key, nil))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+theirs+"/readers/"+reader, thief.key, nil))
	expect(t, 201, e.send(jane.key, box, []byte("for Jane")))
	expect(t, 201, e.send(thief.key, theirs, []byte("for the thief")))
	expect(t, 204, e.do("POST", "/v2/mailboxes/"+theirs+"/ack", thief.key, `{"reader":"`+reader+`","upTo":1}`))
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+theirs+"/readers/"+reader, thief.key, nil))
	if got := e.do("GET", "/v2/mailboxes/"+box+"/messages", jane.key, nil); !strings.Contains(string(got.body), encode([]byte("for Jane"))) {
		t.Fatalf("Jane's message is gone: %s", got.body)
	}
	if e.count("mailbox_readers") != 1 {
		t.Fatal("Jane's reader is gone")
	}
}

// Taking a role away, or lowering it, works from the next request, on all of the member's devices.
func TestLostRolesStopAtOnce(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	p, coord := tm.partner.key, tm.coordinator
	tablet, _ := e.signIn(coord)
	sam := e.newAccount("SamR")
	expect(t, 204, e.grantAccount(p, tm.group, sam, "owner"))

	// From partner to viewer.
	expect(t, 204, e.grantAccount(sam.key, tm.group, coord, "writer"))
	expect(t, 204, e.grantAccount(p, tm.group, sam, "reader"))
	expect(t, 403, e.grantAccount(sam.key, tm.group, coord, "owner"))
	expect(t, 403, e.grantAccount(sam.key, tm.group, sam, "owner"))
	expect(t, 403, e.send(sam.key, tm.group, []byte("x")))
	expect(t, 403, e.do("DELETE", "/v2/mailboxes/"+tm.group, sam.key, nil))

	// Removed.
	expect(t, 201, e.send(tablet, tm.group, []byte("x")))
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+tm.group+"/grants/accounts/"+coord.id, p, nil))
	for _, key := range []string{coord.key, tablet} {
		expect(t, 403, e.send(key, tm.group, []byte("x")))
		expect(t, 403, e.do("GET", "/v2/mailboxes/"+tm.group+"/messages", key, nil))
		expect(t, 403, e.getCloud(key, tm.group))
		expect(t, 403, e.do("GET", "/v2/mailboxes/"+tm.group+"/members", key, nil))
		expect(t, 200, e.do("GET", "/v2/account", key, nil)) // still signed in to their own account
	}
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+tm.group+"/grants/keys/"+hashOf(tm.viewer), p, nil))
	expect(t, 401, e.do("GET", "/v2/mailboxes/"+tm.group+"/messages", tm.viewer, nil)) // its last mailbox
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+tm.vendorBox+"/grants/accounts/"+tm.vendor.id, p, nil))
	expect(t, 403, e.do("GET", "/v2/mailboxes/"+tm.vendorBox+"/messages", tm.vendor.key, nil))

	// The last owner can neither leave nor step down, so there is always someone to manage the team.
	expect(t, 409, e.do("DELETE", "/v2/mailboxes/"+tm.group+"/grants/accounts/"+tm.partner.id, p, nil))
	for _, role := range []string{"writer", "reader"} {
		expect(t, 409, e.grantAccount(p, tm.group, tm.partner, role))
	}
	expect(t, 204, e.grantAccount(p, tm.group, sam, "writer"))
	inbox := newID()
	expect(t, 201, e.mailbox(tm.viewer, inbox, "inbox"))
	expect(t, 409, e.do("DELETE", "/v2/mailboxes/"+inbox+"/grants/keys/"+hashOf(tm.viewer), tm.viewer, nil))
	expect(t, 409, e.grantKey(tm.viewer, inbox, tm.viewer, "sender"))
}

// Someone removed, signed out or left without the mailbox while their upload is on its way can't finish it: the
// checks are made again once it has all arrived.
func TestLosingAccessDuringAnUpload(t *testing.T) {
	type upload struct {
		method, path string
		headers      []string
		waiting      func(e *testEnv) bool // past the first check, waiting for the body
	}
	cloud := upload{"PUT", "/cloud", []string{"Rockgel-Cloud-Base", "0", "Rockgel-Cloud-Epoch", "1"},
		func(e *testEnv) bool { return len(e.srv.transfers) == 1 }}
	message := upload{"POST", "/messages", nil, func(e *testEnv) bool { used, _ := e.memoryHeld(); return used > 0 }}
	for _, up := range []upload{cloud, message} {
		for what, c := range map[string]struct {
			want int
			lose func(e *testEnv, tm *testTeam) resp
		}{
			"removed from the team": {403, func(e *testEnv, tm *testTeam) resp {
				return e.do("DELETE", "/v2/mailboxes/"+tm.group+"/grants/accounts/"+tm.coordinator.id, tm.partner.key, nil)
			}},
			"made a viewer": {403, func(e *testEnv, tm *testTeam) resp {
				return e.grantAccount(tm.partner.key, tm.group, tm.coordinator, "reader")
			}},
			"signed out": {401, func(e *testEnv, tm *testTeam) resp {
				return e.do("DELETE", "/v2/sessions/self", tm.coordinator.key, nil)
			}},
			"the mailbox is deleted": {404, func(e *testEnv, tm *testTeam) resp {
				return e.do("DELETE", "/v2/mailboxes/"+tm.group, tm.partner.key, nil)
			}},
		} {
			e := newEnv(t, 0)
			tm := e.newTeam()
			body, send := io.Pipe()
			req, err := http.NewRequest(up.method, e.url+"/v2/mailboxes/"+tm.group+up.path, body)
			if err != nil {
				t.Fatal(err)
			}
			data := randomBytes(600 << 10)
			req.ContentLength = int64(len(data))
			req.Header.Set("Authorization", "Bearer "+tm.coordinator.key)
			for i := 0; i < len(up.headers); i += 2 {
				req.Header.Set(up.headers[i], up.headers[i+1])
			}
			status := make(chan int, 1)
			go func() {
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					status <- 0
					return
				}
				res.Body.Close()
				status <- res.StatusCode
			}()
			if _, err := send.Write(data[:len(data)/2]); err != nil {
				t.Fatal(err)
			}
			eventually(t, "the server waits for the rest", func() bool { return up.waiting(e) })
			expect(t, 204, c.lose(e, tm))
			_, _ = send.Write(data[len(data)/2:])
			send.Close()
			if got := <-status; got != c.want {
				t.Errorf("%s while sending %s: %d, want %d", what, up.path, got, c.want)
			}
			if e.count("messages") != 0 || e.count("team_clouds") != 0 || e.count("pg_largeobject_metadata") != 0 {
				t.Errorf("%s while sending %s: the data was kept", what, up.path)
			}
		}
	}
}

// Every request that isn't about a mailbox's own contents answers for a mailbox that isn't there exactly as for a
// malformed id, whoever asks.
func TestMailboxesThatArentThere(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	answers := map[string][]string{}
	for _, r := range w.routes() {
		if r.by != byMailboxKey {
			continue
		}
		for _, box := range []string{newID(), "nonsense"} {
			at := r
			at.path = strings.Replace(r.path, w.group, box, 1)
			got := e.request(at, w.partner.key)
			if got.status != 404 {
				t.Errorf("%s with no such mailbox: %d %s", r.pattern, got.status, got.body)
			}
			answers[string(got.body)] = append(answers[string(got.body)], r.pattern)
		}
	}
	if len(answers) != 1 {
		t.Errorf("different answers: %v", slices.Collect(maps.Keys(answers)))
	}
}
