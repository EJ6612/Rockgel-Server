// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Tests of the credentials themselves: device keys, login and recovery keys, and the tokens of invites, waiting
// sign-ins and portal sessions. Each opens one thing, for as long as it should, and nothing that is stored can be
// used as one.

// otherSpellings are the other texts that base64url decodes to the same 32 bytes: the last character of 43 holds
// only 4 bits, and a decoder that isn't strict ignores the 2 to spare.
func otherSpellings(t *testing.T, text string) []string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, text[len(text)-1])
	var others []string
	for spare := 0; spare < 4; spare++ {
		if other := text[:len(text)-1] + string(alphabet[last&^3|spare]); other != text {
			others = append(others, other)
		}
	}
	raw, _ := base64.RawURLEncoding.DecodeString(text)
	for _, o := range others {
		if b, err := base64.RawURLEncoding.DecodeString(o); err != nil || string(b) != string(raw) {
			t.Fatalf("%q isn't another spelling of %q", o, text)
		}
	}
	if len(others) != 3 {
		t.Fatalf("%d other spellings of %q", len(others), text)
	}
	return others
}

// A credential gets 60 requests a minute (R11.8d) however it is written, or one device could take several times its
// share by spelling its key in several ways.
func TestOneCredentialHasOneLimit(t *testing.T) {
	e := newEnv(t, RequestsPerMinute)
	w := e.newWorld()
	e.clock.Advance(time.Minute)
	for what, c := range map[string]struct {
		credential string
		use        func(text string) resp
	}{
		"a device key": {w.partner.key, func(k string) resp { return e.do("GET", "/v2/account", k, nil) }},
		"a viewer's key": {w.viewer, func(k string) resp {
			return e.do("GET", "/v2/mailboxes/"+w.group+"/messages", k, nil)
		}},
		"a portal session": {w.session, func(c string) resp { return e.portalDo("GET", "/account/api/account", c, nil) }},
		"an invite's token": {w.openInvite, func(token string) resp {
			return e.do("GET", "/v2/invites/"+token+"/response", "", nil)
		}},
		"a waiting sign-in's token": {w.approval, func(token string) resp { return e.do("GET", "/v2/sessions/"+token, "", nil) }},
	} {
		answered := 0
		for _, text := range append(otherSpellings(t, c.credential), c.credential) {
			for i := 0; i < RequestsPerMinute+1; i++ {
				if got := c.use(text); got.status < 400 {
					answered++
				}
			}
		}
		if answered != RequestsPerMinute {
			t.Errorf("%s got %d answers in a minute, want %d", what, answered, RequestsPerMinute)
		}
	}
	// The word Bearer has several spellings too.
	key, answered := w.tablet, 0
	for _, auth := range []string{"Bearer " + key, "bearer " + key, "BEARER   " + key, "Bearer " + key + "  "} {
		for i := 0; i < RequestsPerMinute; i++ {
			if got := e.do("GET", "/v2/account", "", nil, "Authorization", auth); got.status == 200 {
				answered++
			}
		}
	}
	if answered != RequestsPerMinute {
		t.Errorf("one key got %d answers in a minute with the header written in different ways, want %d", answered, RequestsPerMinute)
	}
	// Someone else's key isn't slowed down, and neither is this one in the next minute.
	expect(t, 200, e.do("GET", "/v2/account", w.coordinator.key, nil))
	expect(t, 429, e.do("GET", "/v2/account", key, nil))
	e.clock.Advance(time.Minute)
	expect(t, 200, e.do("GET", "/v2/account", key, nil))
}

// Someone who gets a copy of the database gets no credential with it: what is stored is a hash, and sending the
// hash instead doesn't work. (TestStoredHashesAreKeyed covers guessing passwords from it.)
func TestStoredValuesArentCredentials(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	column := func(sql string) string {
		var b []byte
		if err := e.pool.QueryRow(t.Context(), sql).Scan(&b); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return encode(b)
	}
	jane := " FROM accounts WHERE username = 'JaneDoe88'"
	login, recovery := column("SELECT login_hash"+jane), column("SELECT recovery_hash"+jane)
	before := e.snapshot()
	for _, stored := range []string{login, recovery, hashOf(w.partner.loginKey), hashOf(w.partner.recoveryKey)} {
		expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(w.partner.username, stored, newKey())))
		expect(t, 401, e.do("POST", "/v2/sessions", "", recoveryBody(w.partner, stored)))
		expect(t, 401, e.portalDo("POST", "/account/session", "", fmt.Sprintf(`{"username":"JaneDoe88","loginKey":%q}`, stored)))
		expect(t, 401, e.do("DELETE", "/v2/account", w.partner.key, `{"currentLoginKey":"`+stored+`"}`))
		expect(t, 401, e.do("GET", "/v2/account", stored, nil))
	}
	for _, sql := range []string{"SELECT key_hash FROM access_keys WHERE kind = 'account' LIMIT 1", "SELECT key_hash FROM access_keys WHERE kind = 'key' LIMIT 1",
		"SELECT account_id FROM access_keys WHERE kind = 'account' LIMIT 1", "SELECT token_hash FROM portal_sessions"} {
		expect(t, 401, e.do("GET", "/v2/account", column(sql), nil))
		expect(t, 401, e.portalDo("GET", "/account/api/account", column(sql), nil))
	}
	for _, sql := range []string{"SELECT token_hash FROM invites WHERE state = 'requested'", "SELECT creator_key_hash FROM invites LIMIT 1"} {
		expect(t, 410, e.do("GET", "/v2/invites/"+column(sql)+"/response", "", nil))
	}
	for _, sql := range []string{"SELECT token_hash FROM approvals LIMIT 1", "SELECT id FROM approvals LIMIT 1"} {
		expect(t, 410, e.do("GET", "/v2/sessions/"+column(sql), "", nil))
		expect(t, 410, e.do("GET", "/account/session/"+column(sql), "", nil))
	}
	e.wantUnchanged("using what is stored", before)
}

func recoveryBody(a *testAccount, recoveryKey string) string {
	return fmt.Sprintf(`{"username":%q,"recoveryLoginKey":%q,"device":%s}`, a.username, recoveryKey, deviceJSON(newReader(), newKey(), "New phone"))
}

// Nothing the server is told in confidence is in the database as it was sent, in any table or column.
func TestSecretsArentStored(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	var all strings.Builder
	for _, rows := range e.snapshot() {
		all.WriteString(strings.ToLower(rows) + "\n")
	}
	stored := func(b []byte) bool {
		text := all.String()
		return strings.Contains(text, hex.EncodeToString(b)) || strings.Contains(text, strings.ToLower(encode(b))) ||
			strings.Contains(text, hex.EncodeToString([]byte(encode(b))))
	}
	secrets := map[string]string{"a device key": w.partner.key, "a second device's key": w.tablet, "a viewer's key": w.viewer,
		"an inbox send key": w.sendKey, "an invite's token": w.invite, "an open invite's token": w.openInvite,
		"a waiting sign-in's token": w.approval, "a waiting browser's token": w.portalApproval, "a portal session": w.session}
	for what, text := range secrets {
		raw, ok := decode(text, 32)
		if !ok {
			t.Fatalf("%s: %q", what, text)
		}
		if stored(raw) {
			t.Errorf("%s is stored as it is", what)
		}
		if !stored(sum256(raw)) { // or the search would find nothing whatever was stored
			t.Errorf("the hash of %s isn't stored", what)
		}
	}
	for _, a := range []*testAccount{w.partner, w.coordinator, w.vendor, w.stranger} {
		for what, text := range map[string]string{"login key": a.loginKey, "recovery login key": a.recoveryKey} {
			raw, _ := decode(text, 32)
			for form, b := range map[string][]byte{"as it is": raw, "as a plain hash": sum256(raw)} {
				if stored(b) {
					t.Errorf("%s's %s is stored %s", a.username, what, form)
				}
			}
			if !stored(keyedHash(testPepper, sum256(raw))) {
				t.Errorf("%s's %s has no keyed hash", a.username, what)
			}
		}
	}
	if stored(testPepper) {
		t.Error("the login pepper is in the database")
	}
}

// A credential works only where it belongs.
func TestCredentialsDontWorkElsewhere(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	p := w.partner
	before := e.snapshot()
	// The password and the recovery code each only as itself.
	expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(p.username, p.recoveryKey, newKey())))
	expect(t, 401, e.do("POST", "/v2/sessions", "", recoveryBody(p, p.loginKey)))
	expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(p.username, p.key, newKey())))
	expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(w.coordinator.username, p.loginKey, newKey())))
	// Sending both doesn't let a wrong password through on the recovery code.
	expect(t, 401, e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"loginKey":%q,"recoveryLoginKey":%q,"device":%s}`,
		p.username, newKey(), p.recoveryKey, deviceJSON(newReader(), newKey(), "x"))))
	// The recovery code confirms a new password and nothing else (R12.6), so a found code can't quietly delete the
	// account, turn approvals off or lock the owner's devices out.
	code := `"recoveryLoginKey":"` + p.recoveryKey + `"`
	for what, r := range map[string]resp{
		"delete the account":            e.do("DELETE", "/v2/account", p.key, `{`+code+`}`),
		"sign out a device":             e.do("DELETE", "/v2/account/devices/"+w.tabletID, p.key, `{`+code+`}`),
		"turn approvals off":            e.do("PUT", "/v2/account/settings", p.key, `{"requireApproval":false,`+code+`}`),
		"replace the recovery code":     e.do("PUT", "/v2/account/recovery", p.key, fmt.Sprintf(`{%s,"recoveryKeyHash":%q,"wrappedByRecovery":"AAAA"}`, code, hashOf(newKey()))),
		"delete the account in portal":  e.portalDo("DELETE", "/account/api/account", w.session, `{`+code+`}`),
		"delete the team in the portal": e.portalDo("DELETE", "/account/api/teams", w.session, `{`+code+`}`),
		"sign out a device in portal":   e.portalDo("DELETE", "/account/api/devices/"+w.tabletID, w.session, `{`+code+`}`),
		"change the password with a wrong password and the code": e.do("PUT", "/v2/account/password", p.key,
			fmt.Sprintf(`{"currentLoginKey":%q,%s,"newLoginKeyHash":%q,"wrappedByPassword":"AAAA"}`, newKey(), code, hashOf(newKey()))),
	} {
		if r.status != 401 {
			t.Errorf("the recovery code lets someone %s: %d", what, r.status)
		}
	}
	// A device's waiting sign-in and a browser's can't stand in for each other, even once approved.
	expect(t, 410, e.do("GET", "/account/session/"+w.approval, "", nil))
	expect(t, 410, e.do("GET", "/v2/sessions/"+w.portalApproval, "", nil))
	e.wantUnchanged("a credential in the wrong place", before)
	list := e.do("GET", "/v2/account/approvals", p.key, nil).json(t)["approvals"].([]any)
	for _, a := range list {
		expect(t, 204, e.do("POST", "/v2/account/approvals/"+a.(map[string]any)["id"].(string), p.key, `{"approve":true}`))
	}
	expect(t, 410, e.do("GET", "/account/session/"+w.approval, "", nil))
	expect(t, 410, e.do("GET", "/v2/sessions/"+w.portalApproval, "", nil))
	expect(t, 201, e.do("GET", "/v2/sessions/"+w.approval, "", nil))
	expect(t, 201, e.do("GET", "/account/session/"+w.portalApproval, "", nil))
}

// What has been replaced or ended stops working at once, everywhere it was accepted.
func TestReplacedCredentialsStop(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	cookie := e.portalSignIn(a)
	old := *a

	// A new password: the old one neither signs in nor confirms anything, on a device or in the portal.
	a.loginKey = newKey()
	expect(t, 204, e.do("PUT", "/v2/account/password", a.key, fmt.Sprintf(`{"currentLoginKey":%q,"newLoginKeyHash":%q,"wrappedByPassword":"AAAA"}`,
		old.loginKey, hashOf(a.loginKey))))
	expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(a.username, old.loginKey, newKey())))
	expect(t, 401, e.portalDo("POST", "/account/session", "", portalSignInBody(&old)))
	expect(t, 401, e.do("DELETE", "/v2/account", a.key, proofBody(&old)))
	expect(t, 401, e.portalDo("DELETE", "/account/api/account", cookie, proofBody(&old)))
	expect(t, 401, e.do("PUT", "/v2/account/password", a.key, fmt.Sprintf(`{"currentLoginKey":%q,"newLoginKeyHash":%q,"wrappedByPassword":"AAAA"}`,
		old.loginKey, hashOf(newKey()))))

	// A new recovery code.
	a.recoveryKey = newKey()
	expect(t, 204, e.do("PUT", "/v2/account/recovery", a.key, fmt.Sprintf(`{"currentLoginKey":%q,"recoveryKeyHash":%q,"wrappedByRecovery":"AAAA"}`,
		a.loginKey, hashOf(a.recoveryKey))))
	expect(t, 401, e.do("POST", "/v2/sessions", "", recoveryBody(a, old.recoveryKey)))
	expect(t, 401, e.portalDo("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"recoveryLoginKey":%q}`, a.username, old.recoveryKey)))
	expect(t, 401, e.do("PUT", "/v2/account/password", a.key, fmt.Sprintf(`{"recoveryLoginKey":%q,"newLoginKeyHash":%q,"wrappedByPassword":"AAAA"}`,
		old.recoveryKey, hashOf(newKey()))))
	expect(t, 201, e.do("POST", "/v2/sessions", "", recoveryBody(a, a.recoveryKey)))

	// The same phone signing in again gets a new key, and the old one ends, with the invites it made.
	token := newID()
	expect(t, 201, e.do("POST", "/v2/invites", a.key, `{"token":"`+token+`"}`))
	again := newKey()
	expect(t, 201, e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"loginKey":%q,"device":%s}`,
		a.username, a.loginKey, deviceJSON(a.device, again, "Pixel 8"))))
	expect(t, 401, e.do("GET", "/v2/account", a.key, nil))
	expect(t, 200, e.do("GET", "/v2/account", again, nil))
	expect(t, 410, e.do("GET", "/v2/invites/"+token+"/response", "", nil))

	// Signed out is signed out, also for making a mailbox, which otherwise takes keys the server has never seen.
	expect(t, 204, e.do("DELETE", "/v2/sessions/self", again, nil))
	expect(t, 401, e.do("GET", "/v2/account", again, nil))
	expect(t, 401, e.mailbox(again, newID(), "group"))
}

// A proof of work pays for one try at one account, and only the server's own challenges count (R12.2c).
func TestProofOfWorkCantBeReused(t *testing.T) {
	e := newEnv(t, 0)
	body := func(username string) string {
		return e.createAccountBody(&testAccount{username: username, loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()})
	}
	field := func(body, name string) string {
		_, rest, _ := strings.Cut(body, `"`+name+`":"`)
		value, _, _ := strings.Cut(rest, `"`)
		return value
	}
	first, second := body("First"), body("Second")
	expect(t, 201, e.do("POST", "/v2/accounts", "", first))
	withProofOf := func(b, other string) string {
		return strings.NewReplacer(field(b, "challenge"), field(other, "challenge"), field(b, "counter"), field(other, "counter")).Replace(b)
	}
	expect(t, 403, e.do("POST", "/v2/accounts", "", withProofOf(second, first))) // used
	ownChallenge := newReader()
	expect(t, 403, e.do("POST", "/v2/accounts", "", strings.NewReplacer(field(second, "challenge"), ownChallenge,
		field(second, "counter"), solvePow(ownChallenge, testPowBits)).Replace(second))) // solved, but never handed out
	// A try that fails for another reason, such as a name that is taken, uses it up too.
	taken := body("First")
	expect(t, 409, e.do("POST", "/v2/accounts", "", taken))
	expect(t, 403, e.do("POST", "/v2/accounts", "", strings.Replace(taken, `"First"`, `"Fourth"`, 1)))
	// So does one with a wrong counter: guessing counters on the server isn't free either.
	wrong := body("Fifth")
	c, _ := decode(field(wrong, "challenge"), 16)
	bad := randomBytes(8)
	for powOK(c, bad, testPowBits) {
		bad = randomBytes(8)
	}
	expect(t, 403, e.do("POST", "/v2/accounts", "", strings.Replace(wrong, field(wrong, "counter"), encode(bad), 1)))
	expect(t, 403, e.do("POST", "/v2/accounts", "", wrong))
	if n := e.count("accounts"); n != 1 {
		t.Fatalf("%d accounts", n)
	}
}

// Tokens, codes and challenges the server makes are random, and long enough not to be guessed.
func TestMadeUpTokensAreRandom(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	seen := map[string]bool{}
	check := func(what, text string, size int) {
		t.Helper()
		if b, err := decodeAny(text); err != nil || len(b) != size {
			t.Errorf("%s is %q, want %d bytes", what, text, size)
		}
		if seen[text] {
			t.Errorf("%s was made twice: %s", what, text)
		}
		seen[text] = true
	}
	cookies := []string{e.portalSignIn(a), e.portalSignIn(a), e.portalSignIn(a)}
	for _, c := range cookies {
		check("a portal session", c, 32)
	}
	expect(t, 204, e.do("PUT", "/v2/account/settings", a.key, `{"requireApproval":true}`))
	codes := map[string]bool{}
	for i := 0; i < 20; i++ {
		check("a challenge", e.do("GET", "/v2/accounts/challenge", "", nil).json(t)["challenge"].(string), 16)
		r := e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey())).json(t)
		check("a waiting sign-in", r["approval"].(string), 32)
		codes[r["code"].(string)] = true
	}
	for _, item := range e.do("GET", "/v2/account/approvals", a.key, nil).json(t)["approvals"].([]any) {
		check("an approval's id", item.(map[string]any)["id"].(string), 16)
	}
	if len(codes) < 18 { // 20 of a million: two the same is already unlikely
		t.Errorf("only %d different codes in 20", len(codes))
	}
	digits := map[byte]int{}
	for i := 0; i < 5000; i++ {
		code := sixDigits()
		if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
			t.Fatalf("code %q", code)
		}
		digits[code[0]]++
	}
	for d := byte('0'); d <= '9'; d++ {
		if digits[d] < 350 { // about 500 expected
			t.Errorf("only %d of 5000 codes start with %c", digits[d], d)
		}
	}
}

// Signing in to the portal never takes over a cookie the browser already had, which someone else may have put
// there, and each browser has its own session.
func TestPortalSessionIsNew(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	planted := newID()
	r := e.portalDo("POST", "/account/session", planted, portalSignInBody(a))
	expect(t, 201, r)
	first := cookieValue(t, r)
	if first == planted {
		t.Fatal("the planted cookie became a session")
	}
	expect(t, 401, e.portalDo("GET", "/account/api/account", planted, nil))
	second := e.portalSignIn(a)
	expect(t, 204, e.portalDo("DELETE", "/account/session", first, nil))
	expect(t, 401, e.portalDo("GET", "/account/api/account", first, nil))
	expect(t, 200, e.portalDo("GET", "/account/api/account", second, nil))
}
