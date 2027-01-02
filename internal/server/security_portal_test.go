// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Tests of the web portal and the pages against other sites, other people's sessions and hostile settings. The
// browser checks in e2e/ show that a browser enforces the headers.

// Everything that changes something needs the portal's header, which a form or link on another site can't send, even
// with the session and the password. Without it nothing changes, and the visitor isn't even signed out.
func TestPortalChangesNeedTheHeader(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	expect(t, 204, e.do("PUT", "/v2/account/settings", w.partner.key, `{"requireApproval":false,"currentLoginKey":"`+w.partner.loginKey+`"}`))
	before := e.snapshot()
	tried := 0
	for _, r := range w.routes() {
		if !strings.Contains(r.pattern, " /account") || r.method() == "GET" {
			continue
		}
		if r.pattern == "POST /account/session" {
			r.body = portalSignInBody(w.partner)
		}
		for _, h := range [][]string{nil, {portalHeader, ""}, {portalHeader, "0"}, {portalHeader, "true"}, {portalHeader, "1, 1"}, {"X-Requested-With", "XMLHttpRequest"},
			{"Content-Type", "application/x-www-form-urlencoded"}, {"Content-Type", "text/plain"}, {"Sec-Fetch-Site", "same-origin"},
			{"Origin", "https://evil.example"}, {"Rockgel_Portal", "1"}} {
			got := e.request(r, "", append([]string{"Cookie", sessionCookie + "=" + w.session}, h...)...)
			tried++
			if got.status != 403 || got.header.Get("Set-Cookie") != "" || got.header.Get("Clear-Site-Data") != "" {
				t.Errorf("%s with %q: %d %s", r.pattern, h, got.status, got.body)
			}
		}
	}
	if tried != 5*11 {
		t.Errorf("tried %d requests", tried)
	}
	e.wantUnchanged("a portal change without its header", before)
	expect(t, 200, e.portalDo("GET", "/account/api/account", w.session, nil))
}

// A session needs its own account's password for a change: not none, not a wrong one, and not another account's.
func TestPortalChangesNeedThePassword(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, FailedSignInsPerHour: 1000})
	w := e.newWorld()
	before := e.snapshot()
	for _, r := range w.routes() {
		if r.by != byPortalChange {
			continue
		}
		for what, body := range map[string]any{"another account's password": proofBody(w.stranger), "a wrong password": `{"currentLoginKey":"` + newKey() + `"}`,
			"an empty password": `{"currentLoginKey":""}`, "no password": `{}`, "null": `{"currentLoginKey":null}`, "the session as the password": `{"currentLoginKey":"` + w.session + `"}`,
			"the device's key": `{"currentLoginKey":"` + w.partner.key + `"}`} {
			if got := e.portalDo(r.method(), r.path, w.session, body); got.status != 401 {
				t.Errorf("%s with %s: %d %s", r.pattern, what, got.status, got.body)
			}
		}
	}
	e.wantUnchanged("a portal change without the password", before)
}

// A session shows and changes its own account only.
func TestPortalSessionsAreApart(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	mine, theirs := e.portalSignIn(w.stranger), w.session
	account := string(e.portalDo("GET", "/account/api/account", mine, nil).body) + string(e.portalDo("GET", "/account/api/teams", mine, nil).body)
	for _, other := range []string{w.partner.username, w.partner.id, w.partner.device, w.coordinator.username, w.vendor.username, "Tablet"} {
		if strings.Contains(account, other) {
			t.Errorf("the stranger sees %q: %s", other, account)
		}
	}
	before := e.count("mailboxes")
	expect(t, 204, e.portalDo("DELETE", "/account/api/teams", mine, proofBody(w.stranger)))
	if n := e.count("mailboxes"); n != before-1 {
		t.Errorf("deleting one team left %d of %d mailboxes", n, before)
	}
	expect(t, 204, e.portalDo("DELETE", "/account/api/account", mine, proofBody(w.stranger)))
	expect(t, 200, e.portalDo("GET", "/account/api/account", theirs, nil))
	expect(t, 200, e.getCloud(w.viewer, w.group))
	// Two cookies of the name, as when another site plants one: only the browser's first counts, and never both.
	got := e.do("GET", "/account/api/account", "", nil, "Cookie", sessionCookie+"="+newID()+"; "+sessionCookie+"="+theirs)
	expect(t, 401, got)
}

// The cookie is out of reach for scripts, other sites and plain HTTP both when it is set and when it is removed;
// without the same attributes a browser would keep it.
func TestPortalCookieAttributes(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	attributes := func(r resp) string {
		all := r.header.Values("Set-Cookie")
		if len(all) != 1 {
			t.Fatalf("Set-Cookie %q", all)
		}
		_, after, _ := strings.Cut(all[0], ";")
		return strings.TrimSpace(after)
	}
	signIn := e.portalDo("POST", "/account/session", "", portalSignInBody(a))
	expect(t, 201, signIn)
	if got := attributes(signIn); got != "Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Strict" { // and no Domain, as __Host- needs
		t.Errorf("signing in sets a cookie with %q", got)
	}
	cookie := cookieValue(t, signIn)
	if strings.Contains(string(signIn.body), cookie) {
		t.Error("the page's script gets the session's token too")
	}
	for what, r := range map[string]resp{"signing out": e.portalDo("DELETE", "/account/session", cookie, nil),
		"deleting the account": e.portalDo("DELETE", "/account/api/account", e.portalSignIn(a), proofBody(a))} {
		expect(t, 204, r)
		if got := attributes(r); got != "Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict" || !strings.HasPrefix(r.header.Get("Set-Cookie"), sessionCookie+"=;") {
			t.Errorf("%s sets %q", what, r.header.Get("Set-Cookie"))
		}
	}
}

// Every portal answer has the security headers, whatever its status, and none may be kept by a cache but the two
// files that hold nothing personal.
func TestPortalHeadersOnEveryAnswer(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, FailedSignInsPerHour: 2, SignInsPerIPMinute: 30})
	w := e.newWorld()
	seen := map[int]bool{}
	check := func(what string, r resp) {
		t.Helper()
		seen[r.status] = true
		wantPortalHeaders(t, what, r)
		if got := r.header.Get("Cache-Control"); got != "no-store" && !(got == "no-cache" && strings.Contains(what, "/account/assets/")) {
			t.Errorf("%s: Cache-Control %q", what, got)
		}
		if ctype := r.header.Get("Content-Type"); r.status >= 400 && ctype != "application/json" {
			t.Errorf("%s: %d with Content-Type %q", what, r.status, ctype)
		}
	}
	for _, r := range w.routes() {
		if path := strings.Fields(r.pattern)[1]; !strings.HasPrefix(path, "/account") && path != "/privacy" && path != "/terms" {
			continue
		}
		check(r.pattern+" with no session", e.request(r, ""))
		check(r.pattern+" with a wrong session", e.request(r, "", "Cookie", sessionCookie+"="+newID(), portalHeader, "1"))
		if r.method() != "GET" {
			long, wrong := r, r
			long.body = strings.Repeat(" ", maxJSONBytes+1)
			check(r.pattern+" with a long body", e.request(long, "", "Cookie", sessionCookie+"="+w.session, portalHeader, "1"))
			wrong.body = "{"
			if r.pattern != "DELETE /account/session" {
				check(r.pattern+" with a malformed body", e.request(wrong, "", "Cookie", sessionCookie+"="+w.session, portalHeader, "1"))
			}
		}
	}
	cookie := e.portalSignIn(w.vendor)
	check("GET /account/api/account", e.portalDo("GET", "/account/api/account", cookie, nil))
	check("GET /account/api/teams", e.portalDo("GET", "/account/api/teams", cookie, nil))
	check("no such device", e.portalDo("DELETE", "/account/api/devices/"+newReader(), cookie, proofBody(w.vendor)))
	check("a waiting sign-in", e.portalDo("GET", "/account/session/"+w.portalApproval, "", nil))
	check("a sign-in that isn't waiting", e.portalDo("GET", "/account/session/"+newID(), "", nil))
	for i := 0; i < 3; i++ {
		check("wrong passwords", e.portalDo("DELETE", "/account/api/teams", cookie, `{}`))
	}
	for status := range map[int]bool{200: true, 202: true, 204: true, 400: true, 401: true, 403: true, 404: true, 410: true, 413: true, 429: true} {
		if !seen[status] {
			t.Errorf("no answer with status %d was checked", status)
		}
	}
}

// A sign-in that needs approval gives the browser nothing until a signed-in device says yes, and then once.
func TestPortalApprovalIsNeededAndUsedOnce(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	expect(t, 204, e.do("PUT", "/v2/account/settings", a.key, `{"requireApproval":true}`))
	start := func() (path, id string) {
		r := e.portalDo("POST", "/account/session", "", portalSignInBody(a))
		expect(t, 202, r)
		if r.header.Get("Set-Cookie") != "" {
			t.Error("a sign-in that waits already has a cookie")
		}
		list := e.do("GET", "/v2/account/approvals", a.key, nil).json(t)["approvals"].([]any)
		return "/account/session/" + r.json(t)["approval"].(string), list[len(list)-1].(map[string]any)["id"].(string)
	}
	answer := func(id, yes string) resp {
		return e.do("POST", "/v2/account/approvals/"+id, a.key, `{"approve":`+yes+`}`)
	}
	path, id := start()
	for i := 0; i < 3; i++ {
		r := e.portalDo("GET", path, "", nil)
		if r.status != 202 || r.header.Get("Set-Cookie") != "" {
			t.Fatalf("while waiting: %d %q", r.status, r.header.Get("Set-Cookie"))
		}
	}
	expect(t, 204, answer(id, "true"))
	expect(t, 201, e.portalDo("GET", path, "", nil))
	again := e.portalDo("GET", path, "", nil)
	if again.status != 410 || again.header.Get("Set-Cookie") != "" || e.count("portal_sessions") != 1 {
		t.Errorf("the approval works twice: %d", again.status)
	}
	// Declined; too late; and approved, but fetched too late.
	path, id = start()
	expect(t, 204, answer(id, "false"))
	expect(t, 410, answer(id, "true"))
	expect(t, 410, e.portalDo("GET", path, "", nil))
	path, id = start()
	e.clock.Advance(ApprovalTTL)
	expect(t, 410, answer(id, "true"))
	expect(t, 410, e.portalDo("GET", path, "", nil))
	path, id = start()
	expect(t, 204, answer(id, "true"))
	e.clock.Advance(ApprovalTTL)
	late := e.portalDo("GET", path, "", nil)
	if late.status != 410 || late.header.Get("Set-Cookie") != "" || e.count("portal_sessions") != 1 {
		t.Errorf("a late approval: %d", late.status)
	}
	// Deleting the account ends the ones still waiting.
	path, _ = start()
	expect(t, 204, e.do("DELETE", "/v2/account", a.key, proofBody(a)))
	expect(t, 410, e.portalDo("GET", path, "", nil))
}

// One idle limit and one age limit, both exact, whichever call the browser makes; an ended session stays ended.
func TestPortalSessionLimits(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	calls := []func(string) resp{
		func(c string) resp { return e.portalDo("GET", "/account/api/account", c, nil) },
		func(c string) resp { return e.portalDo("GET", "/account/api/teams", c, nil) },
	}
	for i, call := range calls {
		idle, old := e.portalSignIn(a), e.portalSignIn(a)
		if r := call(idle); r.status == 401 {
			t.Fatalf("call %d doesn't work at all", i)
		}
		start := e.clock.Now()
		for e.clock.Now().Add(20 * time.Minute).Before(start.Add(PortalMaxAge)) {
			e.clock.Advance(20 * time.Minute)
			if r := call(old); r.status == 401 {
				t.Fatalf("call %d: a session in use ended after %s", i, e.clock.Now().Sub(start))
			}
		}
		if r := call(idle); r.status != 401 {
			t.Errorf("call %d: an idle session still works: %d", i, r.status)
		}
		e.clock.Advance(start.Add(PortalMaxAge).Sub(e.clock.Now()))
		for j := 0; j < 2; j++ {
			if r := call(old); r.status != 401 {
				t.Errorf("call %d: a session works after 12 hours: %d", i, r.status)
			}
		}
	}
}

// The settings on the pages, and a policy file, come from whoever runs the server. A mistake or a trick in one can't
// become a script on a page where people type their password.
func TestHostileSettingsOnPages(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.md")
	if err := os.WriteFile(policy, []byte(strings.Join(hostilePolicies, "\n\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	const inject = `"><script>alert(1)</script><a href="`
	for _, source := range []string{"javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "https://example.org/" + inject, inject} {
		cfg := Config{SourceURL: source, PrivacyFile: policy, TermsFile: filepath.Join(dir, "missing.md"),
			AppLinks: []AppLink{{inject, "https://example.org/" + inject}, {"<img src=x onerror=alert(1)>", "javascript:alert(1)"},
				{"{{.SourceURL}}", "https://example.org"}}}
		s := New(nil, cfg, time.Now, nil, slog.New(slog.DiscardHandler))
		ts := httptest.NewServer(s.Handler())
		for _, path := range []string{"/account", "/privacy", "/terms", "/join"} {
			res, err := http.Get(ts.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			body := string(b)
			scripts := 0 // the page's own
			if path == "/account" || path == "/join" {
				scripts = 1
			}
			if n := strings.Count(strings.ToLower(body), "<script"); n != scripts {
				t.Errorf("%s with source %q has %d scripts, want %d", path, source, n, scripts)
			}
			tags := regexp.MustCompile(`<[a-zA-Z][^>]*>`).FindAllString(body, -1)
			for _, tag := range tags {
				if regexp.MustCompile(`(?i)\s(on\w+|style|srcdoc)\s*=`).MatchString(regexp.MustCompile(`"[^"]*"`).ReplaceAllString(tag, `""`)) {
					t.Errorf("%s has %s", path, tag)
				}
				if m := regexp.MustCompile(`(?i)(?:href|src|action)="?([^"\s>]*)`).FindStringSubmatch(tag); m != nil {
					scheme := regexp.MustCompile(`^[a-z][a-z0-9+.-]*:`).FindString(strings.ToLower(html.UnescapeString(m[1]))) // none: a path here
					if scheme != "" && scheme != "https:" && !strings.HasPrefix(m[1], "data:image/svg+xml,") {
						t.Errorf("%s links to %q", path, m[1])
					}
				}
			}
			if tag := regexp.MustCompile(`(?i)<(img|iframe|svg|form|input|base|object)`).FindString(body); tag != "" {
				t.Errorf("%s has an element from a setting: %s", path, tag)
			}
		}
		ts.Close()
	}
	// The page body on its own: only the tags the renderer writes.
	for _, src := range hostilePolicies {
		wantOnlyPolicyTags(t, src, string(renderMarkdown(src)))
	}
}

// The invite page hands an invite to the app and to nothing else: what follows the # is matched exactly before it
// is used, and is only ever put in the app's own address or shown as text.
func TestJoinPageScriptIsStrict(t *testing.T) {
	js, err := joinFiles.ReadFile("joinpage/join.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`var m = /(.+)/\.exec\(location\.hash\);`).FindSubmatch(js)
	if m == nil {
		t.Fatal("the pattern for an invite isn't where it was")
	}
	pattern := regexp.MustCompile(string(m[1]))
	secret := newID()
	if got := pattern.FindStringSubmatch("#v2.viewer." + secret); !slices.Equal(got[1:], []string{"viewer", secret}) {
		t.Fatalf("an invite gives %q", got)
	}
	for _, bad := range []string{"", "#", "#v2.viewer.", "#v2.owner." + secret, "#v1.viewer." + secret, "#v2.viewer." + secret + "x", "x#v2.viewer." + secret,
		"#v2.viewer." + secret[1:] + "&", "#v2.viewer." + secret[1:] + "%", "#v2.viewer.javascript:alert(1)", "#v2.viewer." + secret + "\n<script>", "#V2.viewer." + secret} {
		if pattern.MatchString(bad) {
			t.Errorf("%q passes for an invite", bad)
		}
	}
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(", "location.href =", "location.assign", "location.replace",
		"window.open", "postMessage", "fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "document.cookie", "console."} {
		if strings.Contains(string(js), sink) {
			t.Errorf("join.js uses %s", sink)
		}
	}
}

// portal.js keeps nothing in the browser and calls nothing but this server.
func TestPortalScriptKeepsNothing(t *testing.T) {
	js := string(newPortal(Config{}, nil).js)
	for _, bad := range []string{"localStorage", "sessionStorage", "indexedDB", "document.cookie", "console.", "postMessage", "XMLHttpRequest", "WebSocket", "sendBeacon",
		"EventSource", "importScripts", "http://", "Math.random"} {
		if strings.Contains(js, bad) {
			t.Errorf("portal.js uses %s", bad)
		}
	}
	if n := strings.Count(js, "fetch("); n != 1 { // the one that adds the portal's header
		t.Errorf("portal.js calls fetch in %d places", n)
	}
	for _, m := range regexp.MustCompile(`https://[^\s"'<>)]+`).FindAllString(js, -1) {
		t.Errorf("portal.js names another site: %s", m)
	}
}
