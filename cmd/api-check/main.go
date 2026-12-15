// SPDX-License-Identifier: AGPL-3.0-or-later

// Command api-check sends each request in SRS Table 4.7 to a running Rockgel server and checks the answers
// (T-R11b step 8). It makes a few throwaway accounts with random usernames and deletes them at the end, so it
// is safe to run against any server, but run it at most once an hour from one address: the server allows 5
// new accounts an hour from each, and one row checks that limit.
//
//	go run ./cmd/api-check https://rockgel.example.org
//	go run ./cmd/api-check -cacert caddy-root.crt https://192.168.1.20   # a local test server
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

var (
	base   string
	client = &http.Client{Timeout: 2 * time.Minute}
	pass   int
	fail   int
	b64    = base64.RawURLEncoding
)

func rnd(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }
func key() string      { return b64.EncodeToString(rnd(32)) }
func id16() string     { return b64.EncodeToString(rnd(16)) }
func hash(k string) string {
	b, _ := b64.DecodeString(k)
	s := sha256.Sum256(b)
	return b64.EncodeToString(s[:])
}

type answer struct {
	status int
	body   []byte
}

func (a answer) json() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(a.body, &m)
	return m
}

// do sends a request. body may be nil, []byte (sent as octet-stream) or a string (JSON).
func do(method, path, bearer string, body any, headers ...string) answer {
	var rd io.Reader
	ctype := ""
	switch b := body.(type) {
	case []byte:
		rd, ctype = bytes.NewReader(b), "application/octet-stream"
	case string:
		rd, ctype = strings.NewReader(b), "application/json"
	}
	req, err := http.NewRequest(method, base+path, rd)
	if err != nil {
		return answer{0, []byte(err.Error())}
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := client.Do(req)
	if err != nil {
		return answer{0, []byte(err.Error())}
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return answer{res.StatusCode, data}
}

func check(what string, want string, got string, extra ...string) {
	note := ""
	if len(extra) > 0 {
		note = extra[0]
	}
	if got == want && note == "" {
		pass++
		fmt.Printf("  ok    %-66s %s\n", what, got)
	} else {
		fail++
		fmt.Printf("  FAIL  %-66s got %s, expected %s %s\n", what, got, want, note)
	}
}

func code(a answer) string { return fmt.Sprint(a.status) }

// account is a throwaway account with its first device.
type account struct {
	id, username, login, recovery, device string
}

func pow(challenge string, bits int) string {
	c, _ := b64.DecodeString(challenge)
	counter := make([]byte, 8)
	for i := uint64(0); ; i++ {
		binary.BigEndian.PutUint64(counter, i)
		h := sha256.New()
		h.Write([]byte("rockgel/account/pow"))
		h.Write(c)
		h.Write(counter)
		s := h.Sum(nil)
		ok := true
		for j := 0; j < bits && ok; j++ {
			ok = s[j/8]&(0x80>>(j%8)) == 0
		}
		if ok {
			return b64.EncodeToString(counter)
		}
	}
}

func deviceJSON(deviceKey, name string) string {
	return fmt.Sprintf(`{"id":%q,"keyHash":%q,"name":%q,"platform":"other"}`, id16(), hash(deviceKey), name)
}

// accountBody does the proof of work (unless skipped) and returns the body for POST /v2/accounts.
func accountBody(a *account, work bool) string {
	ch := do("GET", "/v2/accounts/challenge", "", nil).json()
	challenge, _ := ch["challenge"].(string)
	bits, _ := ch["bits"].(float64)
	counter := b64.EncodeToString(make([]byte, 8))
	if work {
		counter = pow(challenge, int(bits))
	}
	return fmt.Sprintf(`{"username":%q,"challenge":%q,"counter":%q,"loginKeyHash":%q,"recoveryKeyHash":%q,`+
		`"wrappedByPassword":%q,"wrappedByRecovery":%q,"keyring":%q,"device":%s}`,
		a.username, challenge, counter, hash(a.login), hash(a.recovery), b64.EncodeToString(rnd(61)),
		b64.EncodeToString(rnd(61)), b64.EncodeToString(rnd(300)), deviceJSON(a.device, "api-check"))
}

func newAccount(prefix string) (*account, answer) {
	a := &account{username: prefix + "_" + hex.EncodeToString(rnd(4)), login: key(), recovery: key(), device: key()}
	r := do("POST", "/v2/accounts", "", accountBody(a, true))
	a.id, _ = r.json()["accountId"].(string)
	return a, r
}

func signIn(username, loginKey, deviceKey string) answer {
	return do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"loginKey":%q,"device":%s}`, username, loginKey, deviceJSON(deviceKey, "api-check 2")))
}

func main() {
	cacert := flag.String("cacert", "", "trust this CA certificate (a local test server's)")
	flag.Parse()
	if flag.NArg() != 1 || !strings.HasPrefix(flag.Arg(0), "https://") {
		fmt.Fprintln(os.Stderr, "usage: api-check [-cacert file] https://<server>")
		os.Exit(2)
	}
	base = strings.TrimSuffix(flag.Arg(0), "/")
	if *cacert != "" {
		pem, err := os.ReadFile(*cacert)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	}
	fmt.Printf("Rockgel API check against %s\n", base)
	var made []*account
	defer func() {
		for _, a := range made {
			do("DELETE", "/v2/account", a.device, fmt.Sprintf(`{"currentLoginKey":%q}`, a.login))
		}
		fmt.Printf("%d passed, %d failed\n", pass, fail)
		if fail > 0 {
			os.Exit(1)
		}
	}()

	info := do("GET", "/v2/info", "", nil).json()
	if info["service"] != "rockgel-server" || info["apiVersion"] != float64(2) {
		fail++
		fmt.Printf("  FAIL  not a Rockgel server with API version 2: %v\n", info)
		return
	}
	a, r := newAccount("check")
	check("Create an account in the app (with proof of work)", "201", code(r))
	if r.status != 201 {
		return
	}
	made = append(made, a)
	v, _ := newAccount("vendor")
	made = append(made, v)

	// A team, as the devices would set it up (docs/sync-protocol.md), with its team cloud (R11.7).
	c, _ := newAccount("coord")
	made = append(made, c)
	small := rnd(1000)
	viewer, group, vendorBox := key(), key(), key()
	do("PUT", "/v2/mailboxes/"+group, a.device, `{"kind":"group"}`)
	do("PUT", "/v2/mailboxes/"+group+"/grants/accounts/"+c.id, a.device, `{"role":"writer"}`)
	do("PUT", "/v2/mailboxes/"+group+"/grants/keys/"+hash(viewer), a.device, `{"role":"reader"}`)
	do("PUT", "/v2/mailboxes/"+vendorBox, a.device, `{"kind":"vendor"}`)
	do("PUT", "/v2/mailboxes/"+vendorBox+"/grants/accounts/"+v.id, a.device, `{"role":"reader"}`)
	cloud := "/v2/mailboxes/" + group + "/cloud"
	putCloud := func(device string, base int, data []byte) answer {
		return do("PUT", cloud, device, data, "Rockgel-Cloud-Base", strconv.Itoa(base), "Rockgel-Cloud-Epoch", "1")
	}
	first := putCloud(a.device, 0, small)
	note := map[bool]string{true: "", false: "(the first update failed: " + code(first) + ")"}[first.status == 200]
	check("Read a team cloud with no access key", "401", code(do("GET", cloud, "", nil)))
	check("Read a team cloud with a wrong access key", "401", code(do("GET", cloud, key(), nil)))
	check("Update a team cloud with 33 MiB", "413", code(putCloud(a.device, 1, make([]byte, 33<<20))))
	check("Update a team cloud from an older copy", "409", code(putCloud(c.device, 0, rnd(100))), note)
	rd := do("GET", cloud, viewer, nil)
	if note == "" && !bytes.Equal(rd.body, small) {
		note = "(the copy differs)"
	}
	check("Read a team cloud with the right key (a viewer's)", "200", code(rd), note)
	check("Read a team cloud with a vendor's key", "403", code(do("GET", cloud, v.device, nil)))
	restore := func(device string) answer {
		return do("POST", cloud+"/restore", device, small, "Rockgel-Cloud-Base", "1", "Rockgel-Cloud-Epoch", "1",
			"Rockgel-Restore-From", "00000000-0000-4000-8000-000000000000")
	}
	check("Restore a team cloud backup with a viewer's or the Day-of Coordinator's key", "403 403",
		code(restore(viewer))+" "+code(restore(c.device)))
	l := do("GET", cloud+"/backups", a.device, nil)
	note = ""
	if !strings.Contains(string(l.body), `"backups":[`) {
		note = "(no list of backups)"
	}
	check("List a team cloud's backups", "200", code(l), note)
	fmt.Println("        (The 3 newest backups after changes on 4 days needs the server's clock moved: it is checked by")
	fmt.Println("        go test ./internal/server -run TestCloudBackupsAfterChangesOnFourDays.)")

	do("POST", "/v2/mailboxes/"+group+"/messages", a.device, small)
	f := do("GET", "/v2/mailboxes/"+group+"/messages", viewer, nil)
	note = ""
	if !strings.Contains(string(f.body), `"seq":1,"body":"`) {
		note = "(unexpected body)"
	}
	check("Fetch a mailbox with the right key", "200", code(f), note)
	check("Fetch the group mailbox with a vendor's key", "403", code(do("GET", "/v2/mailboxes/"+group+"/messages", v.device, nil)))
	check("Grant a viewer's device key the owner role on a group mailbox", "409",
		code(do("PUT", "/v2/mailboxes/"+group+"/grants/keys/"+hash(viewer), a.device, `{"role":"owner"}`)))
	// Remove the viewer and the vendor: a new group mailbox with the team cloud and its backups, the old one
	// deleted, the vendor's grant removed.
	group2 := key()
	do("PUT", "/v2/mailboxes/"+group2, a.device, `{"kind":"group"}`)
	do("PUT", "/v2/mailboxes/"+group2+"/cloud", a.device, small, "Rockgel-Cloud-Base", "0", "Rockgel-Cloud-Epoch", "2")
	moved := do("POST", "/v2/mailboxes/"+group2+"/cloud/move", a.device, fmt.Sprintf(`{"from":%q}`, group))
	do("DELETE", "/v2/mailboxes/"+group, a.device, nil)
	do("DELETE", "/v2/mailboxes/"+vendorBox+"/grants/accounts/"+v.id, a.device, nil)
	check("Move a team cloud's backups to the new group mailbox", "204", code(moved))
	check("Read a team cloud with a removed viewer's key", "401", code(do("GET", "/v2/mailboxes/"+group2+"/cloud", viewer, nil)))
	check("Fetch a mailbox with the old key after a member is removed (viewer)", "401", code(do("GET", "/v2/mailboxes/"+group+"/messages", viewer, nil)))
	check("Fetch a mailbox after a member is removed (account)", "403", code(do("GET", "/v2/mailboxes/"+vendorBox+"/messages", v.device, nil)))
	do("DELETE", "/v2/mailboxes/"+group2, a.device, nil)

	// Invites.
	t1, t2, t3 := key(), key(), key()
	do("POST", "/v2/invites", a.device, fmt.Sprintf(`{"token":%q}`, t1))
	do("POST", "/v2/invites/"+t1+"/request", "", small)
	check("Request an invite that was already used", "410", code(do("POST", "/v2/invites/"+t1+"/request", "", rnd(100))))
	do("POST", "/v2/invites", a.device, fmt.Sprintf(`{"token":%q}`, t3))
	welcome := rnd(300)
	codes := []string{
		code(do("POST", "/v2/invites/"+t3+"/request", "", small)), code(do("POST", "/v2/invites/"+t3+"/request", "", small)),
		code(do("POST", "/v2/invites/"+t3+"/approve", a.device, welcome)), code(do("POST", "/v2/invites/"+t3+"/approve", a.device, welcome)),
	}
	w1, w2 := do("GET", "/v2/invites/"+t3+"/response", "", nil), do("GET", "/v2/invites/"+t3+"/response", "", nil)
	codes = append(codes, code(w1), code(w2))
	note = ""
	if !bytes.Equal(w1.body, welcome) || !bytes.Equal(w2.body, welcome) {
		note = "(welcome differs)"
	}
	do("DELETE", "/v2/invites/"+t3+"/response", "", nil)
	check("Repeat a join request, approval and collection (same bytes)", "202 202 204 204 200 200", strings.Join(codes, " "), note)
	check("Request an invite that doesn't exist or has expired", "410", code(do("POST", "/v2/invites/"+t2+"/request", "", small)))

	// Accounts.
	taken := &account{username: strings.ToUpper(a.username), login: key(), recovery: key(), device: key()}
	check("Create an account with a username that is taken, in any letter case", "409", code(do("POST", "/v2/accounts", "", accountBody(taken, true))))
	nowork := &account{username: "nowork_x", login: key(), recovery: key(), device: key()}
	check("Create an account without a valid proof of work", "403", code(do("POST", "/v2/accounts", "", accountBody(nowork, false))))
	wrong, unknown := signIn(a.username, key(), key()), signIn("nobody_"+hex.EncodeToString(rnd(4)), key(), key())
	note = ""
	if !bytes.Equal(wrong.body, unknown.body) {
		note = "(the two answers differ)"
	}
	check("Sign in with a wrong password, and with an unknown username", "401 401", code(wrong)+" "+code(unknown), note)
	kr := do("PUT", "/v2/account/keyring", a.device, fmt.Sprintf(`{"keyring":%q,"baseVersion":1}`, b64.EncodeToString(rnd(300))))
	check("Write the keyring from an older version", "409", code(do("PUT", "/v2/account/keyring", a.device,
		fmt.Sprintf(`{"keyring":%q,"baseVersion":1}`, b64.EncodeToString(rnd(300))))), map[bool]string{true: "", false: "(first write failed)"}[kr.status == 200])
	check("Change the password without the current password or recovery code", "401", code(do("PUT", "/v2/account/password", a.device,
		fmt.Sprintf(`{"newLoginKeyHash":%q,"wrappedByPassword":%q}`, hash(key()), b64.EncodeToString(rnd(61))))))

	do("PUT", "/v2/account/settings", a.device, `{"requireApproval":true}`)
	tablet := key()
	p := signIn(a.username, a.login, tablet)
	approval, _ := p.json()["approval"].(string)
	got := code(p)
	list := do("GET", "/v2/account/approvals", a.device, nil).json()
	if ap, ok := list["approvals"].([]any); ok && len(ap) == 1 {
		do("POST", "/v2/account/approvals/"+ap[0].(map[string]any)["id"].(string), a.device, `{"approve":true}`)
	}
	got += " " + code(do("GET", "/v2/sessions/"+approval, "", nil))
	check("Sign in with approval turned on, then approve", "202 201", got)
	do("DELETE", "/v2/sessions/self", tablet, nil)
	check("Any request with a device key after that device is signed out", "401", code(do("GET", "/v2/account", tablet, nil)))

	// The 11th failed sign-in for one username within an hour. Failures count for usernames that don't exist
	// too, so an unused one serves, and no account is left locked.
	ghost := "locked_" + hex.EncodeToString(rnd(4))
	codes = nil
	for i := 0; i < 11; i++ {
		codes = append(codes, code(signIn(ghost, key(), key())))
	}
	check("An 11th failed sign-in for one username within an hour", "429", codes[10])

	// Account deletion.
	d, _ := newAccount("deleted")
	do("DELETE", "/v2/account", d.device, fmt.Sprintf(`{"currentLoginKey":%q}`, d.login))
	check("Any request with a device key after its account is deleted", "401", code(do("GET", "/v2/account", d.device, nil)))
	check("Sign in to a deleted account", "401", code(signIn(d.username, d.login, key())))

	// New accounts from one address: 4 were made above, so the 5th works and the 6th is refused.
	codes = nil
	for _, prefix := range []string{"fifth", "sixth"} {
		extra, r := newAccount(prefix)
		if r.status == 201 {
			made = append(made, extra)
		}
		codes = append(codes, code(r))
	}
	check("A 6th new account from one IP address within an hour", "201 429", strings.Join(codes, " "))

	// Plain HTTP: the connection must be closed with nothing returned.
	plain, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + strings.TrimPrefix(base, "https://") + "/v2/info")
	res := "refused"
	if err == nil {
		b, _ := io.ReadAll(plain.Body)
		plain.Body.Close()
		res = fmt.Sprintf("HTTP %d", plain.StatusCode)
		if len(b) > 0 {
			res = "data returned"
		}
	}
	check("Any request over plain HTTP", "refused", res)
}
