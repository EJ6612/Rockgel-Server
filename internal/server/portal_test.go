// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// portalDo sends a portal request with the session cookie and the portal header.
func (e *testEnv) portalDo(method, path, cookie string, body any) resp {
	e.t.Helper()
	h := []string{"Rockgel-Portal", "1"}
	if cookie != "" {
		h = append(h, "Cookie", sessionCookie+"="+cookie)
	}
	return e.do(method, path, "", body, h...)
}

// portalSignIn signs in to the portal and returns the session cookie's value.
func (e *testEnv) portalSignIn(a *testAccount) string {
	e.t.Helper()
	r := e.portalDo("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey))
	expect(e.t, 201, r)
	return cookieValue(e.t, r)
}

func cookieValue(t *testing.T, r resp) string {
	t.Helper()
	sc := r.header.Get("Set-Cookie")
	for _, want := range []string{sessionCookie + "=", "Path=/", "Secure", "HttpOnly", "SameSite=Strict", "Max-Age=43200"} {
		if !strings.Contains(sc, want) {
			t.Fatalf("Set-Cookie %q lacks %q", sc, want)
		}
	}
	return strings.TrimPrefix(strings.SplitN(sc, ";", 2)[0], sessionCookie+"=")
}

// portalIcon is the page's icon, a data: URL.
var portalIcon = regexp.MustCompile(`<link rel="icon" href="data:image/svg\+xml,[^"<>]*">`)

// wantPortalHeaders checks the security headers every portal answer has (docs/cloud-api.md, Web portal,
// Security), exactly, so none can be weakened or dropped unnoticed.
func wantPortalHeaders(t *testing.T, what string, r resp) {
	t.Helper()
	want := map[string]string{
		"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'self'; " +
			"form-action 'self'; base-uri 'none'; frame-ancestors 'none'; " +
			"require-trusted-types-for 'script'; trusted-types 'none'",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), " +
			"microphone=(), payment=(), usb=()",
		"Referrer-Policy":        "no-referrer",
		"X-Content-Type-Options": "nosniff",
		"X-Robots-Tag":           "noindex",
	}
	for name, value := range want {
		if got := r.header.Values(name); len(got) != 1 || got[0] != value {
			t.Errorf("%s: %s is %q, want %q", what, name, got, value)
		}
	}
}

// wantClearSiteData checks that an answer asks the browser to forget the portal's cache and storage, or not.
func wantClearSiteData(t *testing.T, what string, r resp, want bool) {
	t.Helper()
	if got := r.header.Get("Clear-Site-Data"); (got == `"cache", "storage"`) != want || (!want && got != "") {
		t.Errorf("%s: Clear-Site-Data %q", what, got)
	}
}

func TestPortalPages(t *testing.T) {
	e := newEnv(t, 0)
	for _, path := range []string{"/account", "/account/teams", "/account/delete", "/privacy", "/terms"} {
		r := e.do("GET", path, "", nil)
		expect(t, 200, r)
		wantPortalHeaders(t, path, r)
		if r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", path, r.header.Get("Cache-Control"))
		}
		body := string(r.body)
		// The icon is in the page (so nothing is fetched); its SVG names its namespace with an http:// URL,
		// which is never loaded, so it is left out of the checks below.
		icon := portalIcon.FindString(body)
		if icon == "" {
			t.Errorf("%s has no icon in the page", path)
		}
		body = strings.Replace(body, icon, "", 1)
		for _, want := range []string{`href="/privacy"`, `href="/terms"`, DefaultAppLinks[0].URL} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
		for _, bad := range []string{"http://", "<style>", "<script>", " style=", "onclick"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q", path, bad)
			}
		}
	}
	if p := string(e.do("GET", "/privacy", "", nil).body); !strings.Contains(p, "<h1>What the Rockgel server stores") ||
		!strings.Contains(p, "<table>") || !strings.Contains(p, "<strong>Your password never reaches the server.</strong>") {
		t.Fatal("the privacy policy isn't rendered")
	}
	for path, ctype := range map[string]string{
		"/account/assets/portal.js":  "text/javascript; charset=utf-8",
		"/account/assets/portal.css": "text/css; charset=utf-8",
	} {
		r := e.do("GET", path, "", nil)
		expect(t, 200, r)
		wantPortalHeaders(t, path, r)
		if r.header.Get("Content-Type") != ctype {
			t.Errorf("%s: Content-Type %q", path, r.header.Get("Content-Type"))
		}
	}
	// Answers to the portal's calls have them too, errors included.
	wantPortalHeaders(t, "a refused call", e.portalDo("GET", "/account/api/account", "", nil))
	wantPortalHeaders(t, "a call without the portal header", e.do("DELETE", "/account/session", "", nil))
}

// portal.js must never need a Trusted Types policy: the CSP allows none, so a browser that enforces them
// would stop the portal at the first use of one of these.
func TestPortalScriptUsesNoTrustedTypesSinks(t *testing.T) {
	js := string(newPortal(Config{}, nil).js)
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
		"Function(", "srcdoc", "createPolicy", "DOMParser", "setHTML", "parseHTML", "createContextualFragment"} {
		if strings.Contains(js, sink) {
			t.Errorf("portal.js uses %s", sink)
		}
	}
	// Timers with a function, never a string of code.
	for _, timer := range []string{"setTimeout(\"", "setInterval(\"", "setTimeout('", "setInterval('"} {
		if strings.Contains(js, timer) {
			t.Errorf("portal.js passes code as a string to a timer")
		}
	}
	// el() sets attributes by name: never an event handler (on...) or a script's src.
	if strings.Contains(js, `"on`) || strings.Contains(js, `el("script"`) {
		t.Error("portal.js sets an event handler attribute or makes a script element")
	}
}

func TestPortalSignInAndAccount(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	// Without the header (a form on another site), or with a wrong password, nothing happens.
	expect(t, 403, e.do("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey)))
	expect(t, 401, e.portalDo("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, newKey())))
	expect(t, 401, e.portalDo("GET", "/account/api/account", "", nil))
	e.clock.Advance(time.Second)
	signIn := e.portalDo("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey))
	expect(t, 201, signIn)
	wantClearSiteData(t, "signing in", signIn, false)
	cookie := cookieValue(t, signIn)
	acct := e.portalDo("GET", "/account/api/account", cookie, nil).json(t)
	if acct["username"] != "JaneDoe88" || len(acct["devices"].([]any)) != 1 {
		t.Fatalf("account %v", acct)
	}
	if via := acct["signIns"].([]any)[0].(map[string]any)["via"]; via != "web portal" {
		t.Fatalf("newest sign-in via %v", via)
	}
	if e.count("portal_sessions") != 1 {
		t.Fatal("no session stored")
	}
	// 30 minutes without use ends the session; so does signing out.
	e.clock.Advance(PortalIdle - time.Second)
	expect(t, 200, e.portalDo("GET", "/account/api/account", cookie, nil))
	e.clock.Advance(PortalIdle)
	expect(t, 401, e.portalDo("GET", "/account/api/account", cookie, nil))
	cookie = e.portalSignIn(a)
	out := e.portalDo("DELETE", "/account/session", cookie, nil)
	expect(t, 204, out)
	wantPortalHeaders(t, "signing out", out)
	wantClearSiteData(t, "signing out", out, true)
	expect(t, 401, e.portalDo("GET", "/account/api/account", cookie, nil))
	// 12 hours after sign-in, even in use.
	cookie = e.portalSignIn(a)
	for i := 0; i < 25; i++ {
		e.clock.Advance(29 * time.Minute)
		e.portalDo("GET", "/account/api/account", cookie, nil)
	}
	expect(t, 401, e.portalDo("GET", "/account/api/account", cookie, nil))
}

func TestPortalApproval(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	e.do("PUT", "/v2/account/settings", a.key, `{"requireApproval":true}`)
	r := e.portalDo("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey))
	expect(t, 202, r)
	wait := "/account/session/" + r.json(t)["approval"].(string)
	expect(t, 202, e.portalDo("GET", wait, "", nil))
	list := e.do("GET", "/v2/account/approvals", a.key, nil).json(t)["approvals"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["kind"] != "portal" || list[0].(map[string]any)["name"] != "web portal" {
		t.Fatalf("approvals %v", list)
	}
	e.do("POST", "/v2/account/approvals/"+list[0].(map[string]any)["id"].(string), a.key, `{"approve":true}`)
	done := e.portalDo("GET", wait, "", nil)
	expect(t, 201, done)
	expect(t, 200, e.portalDo("GET", "/account/api/account", cookieValue(t, done), nil))
	// A device's approval token doesn't open the portal, and the recovery code skips approval.
	expect(t, 201, e.portalDo("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"recoveryLoginKey":%q}`, a.username, a.recoveryKey)))
}

func TestPortalTeamsAndDeleting(t *testing.T) {
	e := newEnv(t, 0)
	jane, sam, coord, photo := e.newAccount("JaneDoe88"), e.newAccount("SamR"), e.newAccount("Coord"), e.newAccount("PhotoCo")
	group, vendorBox := newID(), newID()
	e.mailbox(jane.key, group, "group")
	e.grantAccount(jane.key, group, sam, "owner")
	e.grantAccount(jane.key, group, coord, "writer")
	e.grantKey(jane.key, group, newKey(), "reader")
	e.mailbox(jane.key, vendorBox, "vendor")
	e.grantAccount(jane.key, vendorBox, coord, "owner")
	e.grantAccount(jane.key, vendorBox, photo, "reader")
	e.send(jane.key, group, make([]byte, 1000))
	e.putCloud(jane.key, group, 0, make([]byte, 500))
	e.clock.Advance(24 * time.Hour)
	e.putCloud(coord.key, group, 1, make([]byte, 200)) // yesterday's copy becomes a backup
	backupDay := e.clock.Now().Add(-24 * time.Hour).UTC().Format(time.DateOnly)

	cookie := e.portalSignIn(jane)
	teams := e.portalDo("GET", "/account/api/teams", cookie, nil)
	expect(t, 200, teams)
	body := string(teams.body)
	for _, want := range []string{`"yourRole":"partner"`, `{"username":"Coord","role":"coordinator"}`, `{"username":"SamR","role":"partner"}`,
		`"viewers":1`, `"vendors":["PhotoCo"]`, `"bytes":1700`, `"cloudBackups":["` + backupDay + `"]`} {
		if !strings.Contains(body, want) {
			t.Errorf("teams %s lacks %s", body, want)
		}
	}
	vendorView := string(e.portalDo("GET", "/account/api/teams", e.portalSignIn(photo), nil).body)
	if !strings.Contains(vendorView, `"teams":[]`) || !strings.Contains(vendorView, `"sharedBy":["Coord","JaneDoe88"]`) {
		t.Errorf("vendor's view %s", vendorView)
	}

	proof := `{"currentLoginKey":"` + jane.loginKey + `"}`
	expect(t, 404, e.portalDo("DELETE", "/account/api/backups", cookie, proof)) // account backups are gone
	// Every change needs the header and the password again.
	expect(t, 403, e.do("DELETE", "/account/api/teams", "", proof, "Cookie", sessionCookie+"="+cookie))
	expect(t, 401, e.portalDo("DELETE", "/account/api/teams", cookie, `{"currentLoginKey":"`+newKey()+`"}`))
	// Only a partner can delete the team's data, which takes the team cloud and its backups with it (R12.7e).
	expect(t, 403, e.portalDo("DELETE", "/account/api/teams", e.portalSignIn(coord), `{"currentLoginKey":"`+coord.loginKey+`"}`))
	deleted := e.portalDo("DELETE", "/account/api/teams", cookie, proof)
	expect(t, 204, deleted)
	wantClearSiteData(t, "deleting the team's data", deleted, false) // still signed in
	if e.count("team_clouds") != 0 || e.count("team_cloud_backups") != 0 || e.count("pg_largeobject_metadata") != 0 {
		t.Fatal("the team cloud remains")
	}
	if e.count("mailboxes") != 0 || e.count("messages") != 0 || e.count("access_keys WHERE account_id IS NULL") != 0 {
		t.Fatal("team data remains")
	}
	expect(t, 404, e.do("GET", "/v2/mailboxes/"+group+"/messages", sam.key, nil))

	// Signing out a device, and deleting the account.
	tablet, tabletID := e.signIn(jane)
	expect(t, 404, e.portalDo("DELETE", "/account/api/devices/"+newReader(), cookie, proof))
	expect(t, 204, e.portalDo("DELETE", "/account/api/devices/"+tabletID, cookie, proof))
	expect(t, 401, e.do("GET", "/v2/account", tablet, nil))
	gone := e.portalDo("DELETE", "/account/api/account", cookie, proof)
	expect(t, 204, gone)
	wantPortalHeaders(t, "deleting the account", gone)
	wantClearSiteData(t, "deleting the account", gone, true)
	expect(t, 401, e.portalDo("GET", "/account/api/account", cookie, nil))
	expect(t, 401, e.do("GET", "/v2/account", jane.key, nil))
	if e.count("accounts WHERE username = 'JaneDoe88'") != 0 || e.count("portal_sessions") != 2 {
		t.Fatal("the account or its sessions remain")
	}
}
