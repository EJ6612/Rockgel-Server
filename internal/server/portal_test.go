// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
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

func TestPortalPages(t *testing.T) {
	e := newEnv(t, 0)
	for _, path := range []string{"/account", "/account/teams", "/account/delete", "/privacy", "/terms"} {
		r := e.do("GET", path, "", nil)
		expect(t, 200, r)
		csp := r.header.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "script-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: CSP %q lacks %q", path, csp, want)
			}
		}
		body := string(r.body)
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
	expect(t, 200, e.do("GET", "/account/assets/portal.js", "", nil))
	expect(t, 200, e.do("GET", "/account/assets/portal.css", "", nil))
}

func TestPortalSignInAndAccount(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	// Without the header (a form on another site), or with a wrong password, nothing happens.
	expect(t, 403, e.do("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey)))
	expect(t, 401, e.portalDo("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, newKey())))
	expect(t, 401, e.portalDo("GET", "/account/api/account", "", nil))
	e.clock.Advance(time.Second)
	cookie := e.portalSignIn(a)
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
	expect(t, 204, e.portalDo("DELETE", "/account/session", cookie, nil))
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
	e.upload(jane.key, []byte{1})

	cookie := e.portalSignIn(jane)
	teams := e.portalDo("GET", "/account/api/teams", cookie, nil)
	expect(t, 200, teams)
	body := string(teams.body)
	for _, want := range []string{`"yourRole":"partner"`, `{"username":"Coord","role":"coordinator"}`, `{"username":"SamR","role":"partner"}`,
		`"viewers":1`, `"vendors":["PhotoCo"]`, `"bytes":1000`} {
		if !strings.Contains(body, want) {
			t.Errorf("teams %s lacks %s", body, want)
		}
	}
	vendorView := string(e.portalDo("GET", "/account/api/teams", e.portalSignIn(photo), nil).body)
	if !strings.Contains(vendorView, `"teams":[]`) || !strings.Contains(vendorView, `"sharedBy":["Coord","JaneDoe88"]`) {
		t.Errorf("vendor's view %s", vendorView)
	}

	proof := `{"currentLoginKey":"` + jane.loginKey + `"}`
	// Every change needs the header and the password again.
	expect(t, 403, e.do("DELETE", "/account/api/backups", "", proof, "Cookie", sessionCookie+"="+cookie))
	expect(t, 401, e.portalDo("DELETE", "/account/api/backups", cookie, `{"currentLoginKey":"`+newKey()+`"}`))
	expect(t, 204, e.portalDo("DELETE", "/account/api/backups", cookie, proof))
	if e.count("backups") != 0 {
		t.Fatal("backups remain")
	}
	// Only a partner can delete the team's data.
	expect(t, 403, e.portalDo("DELETE", "/account/api/teams", e.portalSignIn(coord), `{"currentLoginKey":"`+coord.loginKey+`"}`))
	expect(t, 204, e.portalDo("DELETE", "/account/api/teams", cookie, proof))
	if e.count("mailboxes") != 0 || e.count("messages") != 0 || e.count("access_keys WHERE account_id IS NULL") != 0 {
		t.Fatal("team data remains")
	}
	expect(t, 404, e.do("GET", "/v2/mailboxes/"+group+"/messages", sam.key, nil))

	// Signing out a device, and deleting the account.
	tablet, tabletID := e.signIn(jane)
	expect(t, 404, e.portalDo("DELETE", "/account/api/devices/"+newReader(), cookie, proof))
	expect(t, 204, e.portalDo("DELETE", "/account/api/devices/"+tabletID, cookie, proof))
	expect(t, 401, e.do("GET", "/v2/account", tablet, nil))
	expect(t, 204, e.portalDo("DELETE", "/account/api/account", cookie, proof))
	expect(t, 401, e.portalDo("GET", "/account/api/account", cookie, nil))
	expect(t, 401, e.do("GET", "/v2/account", jane.key, nil))
	if e.count("accounts WHERE username = 'JaneDoe88'") != 0 || e.count("portal_sessions") != 2 {
		t.Fatal("the account or its sessions remain")
	}
}
