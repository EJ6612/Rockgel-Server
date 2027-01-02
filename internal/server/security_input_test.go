// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// Tests that hostile input gets a plain refusal: never a 500, never a change, and nothing of it in the answer.

// hostile are values nothing on the server should take for an id, a key, a number or a name.
var hostile = []string{
	"' OR '1'='1", "'; DROP TABLE accounts; --", `\x00`, "\x00", "a\x00b", "\r\nSet-Cookie: a=b", "../../../etc/passwd", "..%2f..%2f",
	"%00", "%", "*", "{mailbox}", "${jndi:ldap://evil.example/a}", "{{7*7}}", "<script>alert(1)</script>", "null", "undefined", "NaN",
	"0", "-1", "9223372036854775808", "1e400", "true", "[]", "{}", "=", "====", "+/+/", "\u202egnp.exe", "ＪａｎｅＤｏｅ", "💍", "é", "\xff\xfe",
	strings.Repeat("A", 42), strings.Repeat("A", 44), strings.Repeat("A", 21), strings.Repeat("A", 23), strings.Repeat("A", 43) + "=",
	strings.Repeat("A", 5000), strings.Repeat("💍", 11), strings.Repeat("-", 64),
}

// direct is do without following redirects, for paths that net/http would tidy up.
func (e *testEnv) direct(method, path, key string, body io.Reader, headers ...string) resp {
	e.t.Helper()
	req, err := http.NewRequest(method, e.url+path, body)
	if err != nil {
		e.t.Fatalf("%q: %v", path, err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("%q: %v", path, err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, data, res.Header}
}

// signedInHeaders carry the partner's key, portal session and the portal's header, so that a request is refused
// for its input and not for who sent it.
func (w *world) signedInHeaders(r apiRoute) []string {
	return append(slices.Clone(r.headers), "Authorization", "Bearer "+w.partner.key, "Cookie", sessionCookie+"="+w.session, portalHeader, "1")
}

func (r apiRoute) reader() io.Reader {
	switch b := r.body.(type) {
	case string:
		return strings.NewReader(b)
	case []byte:
		return strings.NewReader(string(b))
	}
	return nil
}

// Every id in every path, replaced with each hostile value, by someone who is signed in and may make the request.
func TestHostilePaths(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, FailedSignInsPerHour: 1 << 30})
	w := e.newWorld()
	before := e.snapshot()
	tried := 0
	for _, r := range w.routes() {
		pattern, path := strings.Split(strings.Fields(r.pattern)[1], "/"), strings.Split(r.path, "/")
		for i, seg := range pattern {
			if !strings.HasPrefix(seg, "{") || seg == "{$}" {
				continue
			}
			for _, bad := range append(slices.Clone(hostile), "", ".", "..", path[i]+"=", path[i]+" ", path[i][1:], path[i]+"/", path[i]+"\n") {
				at := slices.Clone(path)
				at[i] = url.PathEscape(bad)
				got := e.direct(r.method(), strings.Join(at, "/"), "", r.reader(), w.signedInHeaders(r)...)
				tried++
				if got.status < 300 || got.status >= 500 {
					t.Errorf("%s with %s = %.60q: %d %s", r.pattern, seg, bad, got.status, got.body)
				}
				// A path net/http tidies up ("//", "..") is answered with a redirect: only ever to this server.
				if to := got.header.Get("Location"); to != "" && (to[0] != '/' || strings.HasPrefix(to, "//") || strings.HasPrefix(to, `/\`)) {
					t.Errorf("%s with %s = %q sends the browser to %q", r.pattern, seg, bad, to)
				}
				if len(bad) > 8 && got.header.Get("Location") == "" && strings.Contains(string(got.body), bad) {
					t.Errorf("%s repeats %.60q: %.200s", r.pattern, bad, got.body)
				}
			}
		}
	}
	if tried < 1000 {
		t.Fatalf("only %d requests", tried)
	}
	e.wantUnchanged("a hostile path", before)
}

// A path can't be bent into another site's address, or into another route than the one it names.
func TestPathsStayHere(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	for _, path := range []string{"//evil.example/", "//evil.example/%2e%2e", "/%5cevil.example", "/%2f%2fevil.example", "/account//evil.example",
		"/account/..//evil.example/", "/v2/../../evil.example", "/account/assets/../../../go.mod", "/account/assets/%2e%2e/page.html",
		"/account/assets/..%2f..%2fhttp.go", "/account/assets/", "/account/", "/.env", "/.git/config", "/debug/pprof/", "/metrics", "/v2/", "/v1/info",
		"/V2/info", "/favicon.ico", "/account/assets/page.html"} {
		got := e.direct("GET", path, a.key, nil)
		if to := got.header.Get("Location"); to != "" && (to[0] != '/' || strings.HasPrefix(to, "//") || strings.HasPrefix(to, `/\`)) {
			t.Errorf("%s sends the browser to %q", path, to)
		}
		if got.status < 300 || got.status >= 500 {
			t.Errorf("%s: %d %.100s", path, got.status, got.body)
		}
	}
}

// mayBe says whether value, as JSON, is one a field of that name can really have. TestHostileFields skips those.
func mayBe(field, value string) bool {
	var text string
	_ = json.Unmarshal([]byte(value), &text)
	switch field {
	case "username":
		return regexp.MustCompile(`\A[A-Za-z0-9_]{3,30}\z`).MatchString(text) // someone may be called "null"
	case "requireApproval", "approve":
		return value == "true"
	case "upTo":
		return value == "1" || value == "-1"
	case "baseVersion":
		return value == "1"
	case "name":
		return value[0] == '"' // TestHostileNames has the names that aren't allowed
	case "wrappedByPassword", "wrappedByRecovery", "keyring": // encrypted, so any bytes at all
		b, err := base64.RawURLEncoding.Strict().DecodeString(text)
		return err == nil && len(b) > 0 && (field == "keyring" || len(b) <= maxWrappedBytes) && !strings.ContainsAny(text, "\r\n")
	}
	return false
}

// Every field of every JSON body, replaced with values of the wrong type, size or alphabet, in a request that would
// otherwise be accepted. All are refused, and change nothing.
func TestHostileFields(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, FailedSignInsPerHour: 1 << 30})
	w := e.newWorld()
	values := []string{"null", "1", "-1", "1.5", "1e400", "99999999999999999999", "true", "[]", "{}", `[{"a":1}]`, `{"id":{"id":{}}}`, `""`, `" "`}
	for _, h := range hostile {
		quoted, _ := json.Marshal(h)
		values = append(values, string(quoted))
	}
	routes := w.routes()
	for i, r := range routes { // the three whose sample body is empty
		switch r.pattern {
		case "POST /v2/accounts":
			routes[i].body = e.createAccountBody(&testAccount{username: "Newcomer", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()})
		case "POST /v2/sessions":
			routes[i].body = signInBody(w.coordinator.username, w.coordinator.loginKey, newKey())
		case "POST /account/session":
			routes[i].body = portalSignInBody(w.coordinator)
		}
	}
	before := e.snapshot()
	tried := 0
	for _, r := range routes {
		text, isJSON := r.body.(string)
		if !isJSON {
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal([]byte(text), &fields); err != nil {
			t.Fatal(err)
		}
		try := func(field string, in map[string]any) {
			was := in[field]
			for _, value := range values {
				if mayBe(field, value) {
					continue
				}
				in[field] = json.RawMessage(value)
				body, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				got := e.direct(r.method(), r.path, "", strings.NewReader(string(body)), w.signedInHeaders(r)...)
				tried++
				if got.status < 400 || got.status >= 500 {
					t.Errorf("%s with %s = %.60s: %d %s", r.pattern, field, value, got.status, got.body)
				}
				e.wantUnchanged(fmt.Sprintf("%s with %s = %.60s", r.pattern, field, value), before)
			}
			in[field] = was
		}
		for name, was := range fields {
			try(name, fields)
			if inner, ok := was.(map[string]any); ok {
				for name := range inner {
					try(name, inner)
				}
			}
		}
	}
	if tried < 1000 {
		t.Fatalf("only %d requests", tried)
	}
}

// A body that isn't the JSON object asked for, whatever else it is.
func TestHostileBodies(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, FailedSignInsPerHour: 1 << 30})
	w := e.newWorld()
	before := e.snapshot()
	for _, r := range w.routes() {
		valid, isJSON := r.body.(string)
		if !isJSON {
			continue
		}
		for what, body := range map[string]string{
			"nothing": "", "spaces": "   ", "half of it": valid[:len(valid)/2], "text": "hello", "a number": "1", "an array": "[" + valid + "]", "a string": `"x"`,
			"two objects": valid + valid, "something after it": valid + "x", "a byte order mark": "\ufeff" + valid, "NULs": "\x00\x00", "UTF-16": "{\x00}\x00",
			"a form": "currentLoginKey=x&requireApproval=false", "XML": `<?xml version="1.0"?><!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><a>&b;</a>`,
			"single quotes": "{'a':1}", "a comment": "/**/" + valid, "nested deeply": strings.Repeat("[", 12_000),
			"nested deeply in a field": `{"device":` + strings.Repeat(`{"a":`, 3_000) + "1" + strings.Repeat("}", 3_000) + "}",
		} {
			got := e.direct(r.method(), r.path, "", strings.NewReader(body), w.signedInHeaders(r)...)
			if got.status < 400 || got.status >= 500 {
				t.Errorf("%s with %s: %d %s", r.pattern, what, got.status, got.body)
			}
			if what != "nested deeply in a field" && !strings.HasPrefix(string(got.body), `{"error":"malformed request"}`) {
				t.Errorf("%s with %s answers %s", r.pattern, what, got.body)
			}
			e.wantUnchanged(r.pattern+" with "+what, before)
		}
	}
}

// Small JSON bodies stop at 16 KiB, before anything is done with them, whether or not the request says how long it
// is. Only the two that carry a keyring may be larger.
func TestLongJSONBodies(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, FailedSignInsPerHour: 1 << 30})
	w := e.newWorld()
	before := e.snapshot()
	for _, r := range w.routes() {
		valid, isJSON := r.body.(string)
		if !isJSON {
			continue
		}
		size := maxJSONBytes
		if r.pattern == "POST /v2/accounts" || r.pattern == "PUT /v2/account/keyring" {
			size = 2 * MaxKeyringBytes
		}
		long := valid + strings.Repeat(" ", size+1-len(valid)) // a request it would accept, but for its length
		for what, body := range map[string]io.Reader{"a length": strings.NewReader(long), "no length": io.MultiReader(strings.NewReader(long))} {
			if got := e.direct(r.method(), r.path, "", body, w.signedInHeaders(r)...); got.status != 413 {
				t.Errorf("%s with %d bytes and %s: %d %s", r.pattern, len(long), what, got.status, got.body)
			}
		}
		e.wantUnchanged("a long "+r.pattern, before)
	}
}

// The numbers in the team cloud's headers, and in a fetch's address.
func TestHostileNumbers(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	p, box := w.partner.key, "/v2/mailboxes/"+w.group
	before := e.snapshot()
	bad := []string{"", " ", "-1", "1.0", "1e0", "0x1", "1_0", "1 1", "1,1", "one", "9223372036854775807", "9223372036854775808", "-9223372036854775808",
		"99999999999999999999999", "١", "1;DROP TABLE team_clouds"}
	send := func(base, epoch, from string) []resp {
		h := []string{"Rockgel-Cloud-Base", base, "Rockgel-Cloud-Epoch", epoch, "Rockgel-Restore-From", from}
		return []resp{e.do("PUT", box+"/cloud", p, []byte("x"), h[:4]...), e.do("POST", box+"/cloud/restore", p, []byte("x"), h...)}
	}
	for _, v := range bad {
		for _, r := range send(v, "1", w.backup) {
			expect(t, 400, r)
		}
		for _, r := range send("2", v, w.backup) {
			expect(t, 400, r)
		}
	}
	for _, epoch := range []string{"0", "4294967296"} { // an epoch is 1 to 4 bytes
		for _, r := range send("2", epoch, w.backup) {
			expect(t, 400, r)
		}
	}
	for _, base := range []string{"0", "1", "3", "9223372036854775806"} { // numbers, but not the current version
		for _, r := range send(base, "1", w.backup) {
			expect(t, 409, r)
		}
	}
	for _, from := range []string{"", "x", strings.ToUpper(w.backup), w.backup + " x", "{" + w.backup + "}", strings.ReplaceAll(w.backup, "-", ""),
		newUUIDForTest(), "' OR '1'='1", "../" + w.backup} {
		if from == w.backup {
			continue // no letters in it to change
		}
		expect(t, 404, e.do("POST", box+"/cloud/restore", p, []byte("x"), "Rockgel-Cloud-Base", "2", "Rockgel-Cloud-Epoch", "1", "Rockgel-Restore-From", from))
	}
	e.wantUnchanged("a hostile header", before)

	// A fetch takes what it can of the address and never gives more than a page, or anything of another mailbox.
	for i := 0; i < MaxMessagesPerFetch+20; i++ {
		expect(t, 201, e.send(p, w.group, []byte("m")))
	}
	other := encode([]byte("a new group secret")) // waits in the viewer's inbox
	for _, v := range append(slices.Clone(bad), hostile...) {
		for _, query := range []string{"after=" + url.QueryEscape(v), "limit=" + url.QueryEscape(v), "after=-5&limit=" + url.QueryEscape(v),
			"after=0&after=" + url.QueryEscape(v) + "&limit=100000", "mailbox=" + w.inbox + "&key=" + url.QueryEscape(v)} {
			got := e.do("GET", box+"/messages?"+query, p, nil)
			expect(t, 200, got)
			var page struct {
				Messages []struct{ Seq int64 }
				More     bool
			}
			if err := json.Unmarshal(got.body, &page); err != nil || len(page.Messages) > MaxMessagesPerFetch || strings.Contains(string(got.body), other) {
				t.Errorf("a fetch with %.80s: %d messages, %v", query, len(page.Messages), err)
			}
		}
	}
	expect(t, 200, e.do("GET", box+"/messages?%zz=%&;;&after", p, nil)) // not a query at all
}

// An acknowledgement can neither go back nor past the messages there are, which would lose ones not sent yet.
func TestHostileAcknowledgements(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	reader := newReader()
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+tm.group+"/readers/"+reader, tm.viewer, nil))
	for i := 0; i < 3; i++ {
		expect(t, 201, e.send(tm.partner.key, tm.group, []byte("m")))
	}
	ack := func(upTo string) resp {
		return e.do("POST", "/v2/mailboxes/"+tm.group+"/ack", tm.viewer, `{"reader":"`+reader+`","upTo":`+upTo+`}`)
	}
	expect(t, 204, ack("2"))
	for _, upTo := range []string{"-1", "0", "1", "-9223372036854775808"} {
		expect(t, 204, ack(upTo))
		if n := e.count("messages"); n != 1 {
			t.Fatalf("%d messages after acknowledging %s", n, upTo)
		}
	}
	expect(t, 204, ack("9223372036854775807"))
	expect(t, 201, e.send(tm.partner.key, tm.group, []byte("sent after")))
	expect(t, 204, ack("0")) // each acknowledgement deletes what every reader has
	if got := e.do("GET", "/v2/mailboxes/"+tm.group+"/messages", tm.viewer, nil); !strings.Contains(string(got.body), encode([]byte("sent after"))) {
		t.Fatalf("a message sent after a huge acknowledgement is lost: %s", got.body)
	}
	for _, upTo := range []string{"9223372036854775808", "1.5", `"1"`} {
		expect(t, 400, ack(upTo))
	}
}

// Names that could pass for someone else's, or upset whatever shows them.
func TestHostileNames(t *testing.T) {
	e := newEnv(t, 0)
	jane := e.newAccount("JaneDoe88")
	for _, name := range []string{"JaneDоe88" /* a Cyrillic o */, "JaneDoe88\u200b", "\ufeffJaneDoe88", "Jane\u202eDoe", "ＪａｎｅＤｏｅ８８", " JaneDoe88", "JaneDoe88 ",
		"Jane.Doe", "Jane-Doe", "Jane Doe", "Jane\tDoe", "Jane\nDoe", "JaneDoe88\n", "Jane\x00Doe", "jane@example.org", "<b>Jane</b>", "Jane'--", "ab", strings.Repeat("a", 31), ""} {
		a := &testAccount{username: "Placeholder", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
		quoted, _ := json.Marshal(name)
		expect(t, 400, e.do("POST", "/v2/accounts", "", strings.Replace(e.createAccountBody(a), `"Placeholder"`, string(quoted), 1)))
	}
	for _, same := range []string{"JANEDOE88", "janedoe88", "jAnEdOe88"} { // no two accounts whose names differ only in case
		a := &testAccount{username: same, loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
		expect(t, 409, e.do("POST", "/v2/accounts", "", e.createAccountBody(a)))
	}

	rename := func(name string) resp {
		quoted, _ := json.Marshal(name)
		return e.do("PUT", "/v2/account/devices/self", jane.key, `{"name":`+string(quoted)+`}`)
	}
	for _, name := range []string{"", "   ", "\n", "a\x00b", "a\nb", "a\rb", "a\x1b[31mb", "a\x7fb", "a\u0085b", strings.Repeat("a", 41), strings.Repeat("💍", 41)} {
		expect(t, 400, rename(name))
	}
	// Anything else is only text. It reaches the portal as JSON, in which it can't end the page's script or start
	// a tag, whatever reads it.
	for _, name := range []string{`<img src=x onerror=alert(1)>`, `</script><script>alert(1)//`, `"><svg/onload=alert(1)>`, "Jane & Sam's", "'; DROP TABLE accounts; --",
		"日本語の携帯", strings.Repeat("💍", 40)} {
		expect(t, 204, rename(name))
		got := e.portalDo("GET", "/account/api/account", e.portalSignIn(jane), nil)
		if got.header.Get("Content-Type") != "application/json" || strings.ContainsAny(string(got.body), "<>&") {
			t.Errorf("%q reaches the browser as %s", name, got.body)
		}
		if shown := got.json(t)["devices"].([]any)[0].(map[string]any)["name"]; shown != name {
			t.Errorf("%q became %q", name, shown)
		}
	}
	if e.count("accounts") != 1 {
		t.Fatal("an account with a hostile name was made")
	}
}

// What the server stores for others is limited in kind and size, whatever the sender says it is.
func TestBlobsAreOnlyBytes(t *testing.T) {
	e := newEnv(t, 0)
	w := e.newWorld()
	page := []byte("<!DOCTYPE html><script>alert(1)</script>")
	expect(t, 201, e.do("POST", "/v2/mailboxes/"+w.group+"/messages", w.partner.key, page, "Content-Type", "text/html"))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+w.group+"/cloud", w.partner.key, page, "Content-Type", "text/html",
		"Rockgel-Cloud-Base", "2", "Rockgel-Cloud-Epoch", "1"))
	expect(t, 204, e.do("POST", "/v2/invites/"+w.invite+"/approve", w.partner.key, page, "Content-Type", "text/html"))
	for path, key := range map[string]string{"/v2/mailboxes/" + w.group + "/cloud": w.viewer, "/v2/invites/" + w.invite + "/response": "",
		"/v2/mailboxes/" + w.group + "/cloud/backups/" + w.backup: w.viewer} {
		if got := e.do("GET", path, key, nil); got.header.Get("Content-Type") != "application/octet-stream" {
			t.Errorf("%s is sent as %q", path, got.header.Get("Content-Type"))
		}
	}
	if got := e.do("GET", "/v2/mailboxes/"+w.group+"/messages", w.viewer, nil); got.header.Get("Content-Type") != "application/json" || strings.Contains(string(got.body), "<") {
		t.Errorf("messages are sent as %q: %s", got.header.Get("Content-Type"), got.body)
	}
	// Join requests and approvals: up to 64 KiB, and never empty.
	path := "/v2/invites/" + w.openInvite + "/request"
	expect(t, 413, e.do("POST", path, "", make([]byte, MaxInviteBlobBytes+1)))
	expect(t, 413, e.direct("POST", path, "", io.MultiReader(strings.NewReader(strings.Repeat("x", MaxInviteBlobBytes+1)))))
	expect(t, 400, e.do("POST", path, "", []byte{}))
	expect(t, 202, e.do("GET", "/v2/invites/"+w.openInvite+"/response", "", nil)) // still open
	expect(t, 202, e.do("POST", path, "", make([]byte, MaxInviteBlobBytes)))
	expect(t, 413, e.do("POST", "/v2/invites/"+w.openInvite+"/approve", w.partner.key, make([]byte, MaxInviteBlobBytes+1)))
	expect(t, 400, e.do("POST", "/v2/invites/"+w.openInvite+"/approve", w.partner.key, []byte{}))
	// A wrapped account key: up to 256 bytes.
	for size, want := range map[int]int{0: 400, 1: 204, maxWrappedBytes: 204, maxWrappedBytes + 1: 400, 5000: 400} {
		expect(t, want, e.do("PUT", "/v2/account/recovery", w.partner.key, fmt.Sprintf(`{"currentLoginKey":%q,"recoveryKeyHash":%q,"wrappedByRecovery":%q}`,
			w.partner.loginKey, hashOf(newKey()), encode(make([]byte, size)))))
	}
}

// App links are the only addresses a setting puts on the pages: only https ones are taken.
func TestAppLinksAreOnlyHTTPS(t *testing.T) {
	for _, bad := range []string{"javascript:alert(1)", "JavaScript:alert(1)", " javascript:alert(1)", "java\tscript:alert(1)", "data:text/html,<script>alert(1)</script>",
		"http://example.org/app", "//evil.example/app", "/app", "app", "https:", "https:///app", "https:evil", "ftp://example.org", "intent://x#Intent;end", ""} {
		if got := ParseAppLinks("App=" + bad); !slices.Equal(got, DefaultAppLinks) {
			t.Errorf("%q gives %v", bad, got)
		}
	}
	good := []AppLink{{"App Store", "https://example.org/a?b=c"}}
	if got := ParseAppLinks(`Bad=javascript:alert(1);App Store=https://example.org/a?b=c;=https://example.org;Also bad`); !slices.Equal(got, good) {
		t.Errorf("got %v", got)
	}
}

// Fuzz tests: `go test` runs the examples below; `go test -fuzz FuzzPolicyPage ./internal/server` looks for more.

func FuzzDecode(f *testing.F) {
	for _, s := range append(slices.Clone(hostile), newKey(), newReader(), "", "AA", "A") {
		f.Add(s, 32)
		f.Add(s, 16)
	}
	f.Fuzz(func(t *testing.T, text string, n int) {
		b, ok := decode(text, n)
		if !ok {
			if b != nil {
				t.Fatalf("%q was refused, but gave %d bytes", text, len(b))
			}
			return
		}
		if len(b) != n || n < 1 || n > 48 {
			t.Fatalf("%q gave %d bytes, want %d", text, len(b), n)
		}
		if !regexp.MustCompile(`\A[A-Za-z0-9_-]+\z`).MatchString(text) {
			t.Fatalf("%q was accepted", text)
		}
		if again, ok := decode(encode(b), n); !ok || string(again) != string(b) {
			t.Fatalf("%q doesn't survive being encoded again", text)
		}
	})
}

func FuzzNetwork(f *testing.F) {
	for _, s := range append(slices.Clone(hostile), "203.0.113.7", "2001:db8:1:2:3:4:5:6", "::1", "::ffff:203.0.113.7", "fe80::1%eth0", "::", "1.2.3") {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ip string) {
		got := network(ip)
		a, err := netip.ParseAddr(ip)
		if err != nil || a.Is4() || a.Is4In6() {
			if got != ip {
				t.Fatalf("network(%q) is %q", ip, got)
			}
			return
		}
		p, err := netip.ParsePrefix(got)
		if err != nil || p.Bits() != 64 || !p.Contains(a.WithZone("")) || p.Masked() != p {
			t.Fatalf("network(%q) is %q", ip, got)
		}
		// Every address of the /64 counts as the same one.
		other := a.As16()
		for i := 8; i < 16; i++ {
			other[i] ^= 0xa5
		}
		if o := netip.AddrFrom16(other); !o.Is4In6() && network(o.String()) != got {
			t.Fatalf("%s and %s are counted apart", a, o)
		}
	})
}

func FuzzAppLinks(f *testing.F) {
	for _, s := range hostile {
		f.Add("App=" + s)
		f.Add("App=https://" + s + ";" + s + "=https://example.org")
	}
	f.Fuzz(func(t *testing.T, text string) {
		links := ParseAppLinks(text)
		if len(links) == 0 {
			t.Fatal("no links at all")
		}
		for _, l := range links {
			u, err := url.Parse(l.URL)
			if err != nil || u.Scheme != "https" || u.Host == "" || strings.TrimSpace(l.Name) == "" {
				t.Fatalf("%q gave %+v", text, l)
			}
		}
	})
}

// wantOnlyPolicyTags checks that a rendered policy has no tag or attribute but the ones renderMarkdown writes, and
// no link but to an https address or a path on this server.
func wantOnlyPolicyTags(t *testing.T, src, out string) {
	t.Helper()
	tag := regexp.MustCompile(`\A</?(?:h[1-4]|p|ul|li|table|tr|th|td|strong|code)>`)
	link := regexp.MustCompile(`\A<a href="([^"]*)">`)
	for rest := out; ; {
		i := strings.IndexByte(rest, '<')
		text := rest
		if i >= 0 {
			text = rest[:i]
		}
		if strings.ContainsAny(text, `>"'`) {
			t.Fatalf("%q renders with a stray character in the text %q", src, text)
		}
		if i < 0 {
			return
		}
		rest = rest[i:]
		if m := tag.FindString(rest); m != "" {
			rest = rest[len(m):]
		} else if m := link.FindStringSubmatch(rest); m != nil {
			if to := html.UnescapeString(m[1]); !strings.HasPrefix(to, "https://") && !strings.HasPrefix(to, "/") {
				t.Fatalf("%q links to %q", src, to)
			}
			rest = rest[len(m[0]):]
		} else if strings.HasPrefix(rest, "</a>") {
			rest = rest[len("</a>"):]
		} else {
			t.Fatalf("%q renders %q", src, rest)
		}
	}
}

// Whoever runs a server can put their own policy file on it. Nothing in one becomes a script.
var hostilePolicies = []string{
	"<script>alert(1)</script>", "# <img src=x onerror=alert(1)>", "- <svg/onload=alert(1)>", "| <b>a</b> | b |\n|---|---|\n| <iframe src=x> | c |",
	"[x](javascript:alert(1))", "[x](JAVASCRIPT:alert(1))", "[x](data:text/html,<script>)", `[x](https://a"onmouseover="alert(1))`, "[x](https://a'onmouseover='alert(1))",
	"[<img src=x>](https://example.org)", "[a](https://x`y`z)", "**[a](https://x**y)", "`[a](https://x`y)", "[a](https://<b>)", "**<i>**", "`<i>`",
	"<!-- a comment", "<!-- a --><script>alert(1)</script>", "&lt;script&gt;", "&#60;script&#62;", "[a](/\"><script>)", "\\<script\\>", "<scr\x00ipt>",
	"#######", "|", "-", "- ", "||||", "| a", "```\n<script>\n```",
}

func FuzzPolicyPage(f *testing.F) {
	for _, s := range append(slices.Clone(hostile), hostilePolicies...) {
		f.Add(s)
		f.Add("# Title\n\n" + s + "\n- " + s + "\n  " + s + "\n| " + s + " |")
	}
	f.Fuzz(func(t *testing.T, src string) {
		if !utf8.ValidString(src) {
			return
		}
		wantOnlyPolicyTags(t, src, string(renderMarkdown(src)))
	})
}
