// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// One test per row of SRS Table 4.7 (except plain HTTP, which Caddy refuses; see deploy/Caddyfile).

func TestReadCloudWithNoKey(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 0, []byte{1}))
	expect(t, 401, e.getCloud("", tm.group))
}

func TestReadCloudWithWrongKey(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 0, []byte{1}))
	expect(t, 401, e.getCloud(newKey(), tm.group))
}

func TestUpdateCloudWith33MiB(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	expect(t, 413, e.putCloud(tm.partner.key, tm.group, 0, make([]byte, 33<<20)))
	if e.count("team_clouds") != 0 || e.count("pg_largeobject_metadata") != 0 {
		t.Fatal("a refused update left data behind")
	}
}

// A copy at the limit comes back exactly, to every member who may read it.
func TestCloudAtTheLimitRoundTrips(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	data := randomBytes(MaxCloudBytes)
	saved := e.putCloud(tm.coordinator.key, tm.group, 0, data)
	expect(t, 200, saved)
	if got := saved.json(t); got["version"] != float64(1) || got["sizeBytes"] != float64(MaxCloudBytes) {
		t.Fatalf("saved %v", got)
	}
	for _, key := range []string{tm.partner.key, tm.coordinator.key, tm.viewer} {
		r := e.getCloud(key, tm.group)
		expect(t, 200, r)
		if !bytes.Equal(r.body, data) || r.header.Get("Rockgel-Cloud-Version") != "1" || r.header.Get("Rockgel-Cloud-Epoch") != "1" {
			t.Fatal("a 32 MiB team cloud came back different")
		}
	}
}

func TestRateLimit61st(t *testing.T) {
	if RequestsPerMinute != 60 {
		t.Fatalf("limit is %d, want 60", RequestsPerMinute)
	}
	e := newEnv(t, 0)
	tm := e.newTeam()
	other, _ := e.signIn(tm.partner)
	e.restart(RequestsPerMinute, generous(Config{MaxBackupTransfers: 4}))
	for i := 0; i < 60; i++ {
		expect(t, 404, e.getCloud(tm.partner.key, tm.group)) // no team cloud yet
	}
	expect(t, 429, e.getCloud(tm.partner.key, tm.group))
	// Another device is not affected, and the next minute starts afresh.
	expect(t, 404, e.getCloud(other, tm.group))
	e.clock.Advance(time.Minute)
	expect(t, 404, e.getCloud(tm.partner.key, tm.group))
}

// Changes on 4 of 5 days, by the partner and the coordinator: the server keeps how the cloud stood at the end
// of each day that changed, and only the 3 newest (R11.7e, R11.9a). The current copy and its backup share
// their data.
func TestCloudBackupsAfterChangesOnFourDays(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	version := 0
	update := func(key string, b byte) {
		t.Helper()
		expect(t, 200, e.putCloud(key, tm.group, version, []byte{b}))
		version++
	}
	day := func() string { return e.clock.Now().UTC().Format(time.DateOnly) }
	var changed []string
	for d := 1; d <= 5; d++ {
		if d != 3 {
			changed = append(changed, day())
			update(tm.partner.key, byte(10*d))
			update(tm.coordinator.key, byte(10*d+1)) // the day's last copy is the one kept
		}
		e.clock.Advance(24 * time.Hour)
	}
	// Day 5's copy is still current: it becomes a backup at the next update or clean-up.
	if got, want := e.cloudBackupDays(tm.viewer, tm.group), []string{changed[2], changed[1], changed[0]}; !reflect.DeepEqual(got, want) {
		t.Fatalf("backups %v, want %v", got, want)
	}
	if _, err := Cleanup(t.Context(), e.pool, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	got := e.cloudBackupDays(tm.partner.key, tm.group)
	if want := []string{changed[3], changed[2], changed[1]}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after the clean-up, backups %v, want the 3 newest %v", got, want)
	}
	if n := e.count("pg_largeobject_metadata"); n != CloudBackupsKept {
		t.Fatalf("%d stored copies, want %d: the newest backup shares the current copy's data, and the oldest's goes", n, CloudBackupsKept)
	}
	list := e.do("GET", "/v2/mailboxes/"+tm.group+"/cloud/backups", tm.coordinator.key, nil).json(t)["backups"].([]any)
	newest := list[0].(map[string]any)
	if newest["version"] != float64(8) || newest["epoch"] != float64(1) || newest["sizeBytes"] != float64(1) {
		t.Fatalf("newest backup %v", newest)
	}
	dl := e.do("GET", "/v2/mailboxes/"+tm.group+"/cloud/backups/"+newest["id"].(string), tm.viewer, nil)
	expect(t, 200, dl)
	if !bytes.Equal(dl.body, []byte{51}) || dl.header.Get("Rockgel-Cloud-Version") != "8" {
		t.Fatalf("downloaded %v, version %s", dl.body, dl.header.Get("Rockgel-Cloud-Version"))
	}
	expect(t, 404, e.do("GET", "/v2/mailboxes/"+tm.group+"/cloud/backups/"+newUUIDForTest(), tm.viewer, nil))
	expect(t, 404, e.do("GET", "/v2/mailboxes/"+tm.group+"/cloud/backups/not-an-id", tm.viewer, nil))
}

func TestUpdateCloudFromOlderCopy(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 0, []byte{1}))
	expect(t, 409, e.putCloud(tm.partner.key, tm.group, 0, []byte{2}))     // made before the first copy
	expect(t, 200, e.putCloud(tm.coordinator.key, tm.group, 1, []byte{3})) // made from the newest
	expect(t, 409, e.putCloud(tm.partner.key, tm.group, 1, []byte{4}))     // the coordinator's came first
	if r := e.getCloud(tm.viewer, tm.group); !bytes.Equal(r.body, []byte{3}) || r.header.Get("Rockgel-Cloud-Version") != "2" {
		t.Fatalf("got %v, version %s", r.body, r.header.Get("Rockgel-Cloud-Version"))
	}
	if e.count("pg_largeobject_metadata") != 1 {
		t.Fatal("refused or replaced copies left data behind")
	}
	// Bad headers, an empty body, and a viewer, who only reads.
	expect(t, 400, e.do("PUT", "/v2/mailboxes/"+tm.group+"/cloud", tm.partner.key, []byte{5}, "Rockgel-Cloud-Epoch", "1"))
	expect(t, 400, e.do("PUT", "/v2/mailboxes/"+tm.group+"/cloud", tm.partner.key, []byte{5}, "Rockgel-Cloud-Base", "2"))
	expect(t, 400, e.do("PUT", "/v2/mailboxes/"+tm.group+"/cloud", tm.partner.key, []byte{5},
		"Rockgel-Cloud-Base", "2", "Rockgel-Cloud-Epoch", "4294967296"))
	expect(t, 400, e.putCloud(tm.partner.key, tm.group, 2, []byte{}))
	expect(t, 403, e.putCloud(tm.viewer, tm.group, 2, []byte{5}))
}

func TestReadCloudWithVendorKey(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 0, []byte{1}))
	expect(t, 403, e.getCloud(tm.vendor.key, tm.group))
	expect(t, 403, e.do("GET", "/v2/mailboxes/"+tm.group+"/cloud/backups", tm.vendor.key, nil))
	expect(t, 403, e.putCloud(tm.vendor.key, tm.group, 1, []byte{2}))
	// Only a group mailbox has a team cloud.
	expect(t, 409, e.getCloud(tm.vendor.key, tm.vendorBox))
	expect(t, 409, e.putCloud(tm.partner.key, tm.vendorBox, 0, []byte{1}))
}

// Only a partner restores (R11.7f). The restored copy, encrypted again on the device, becomes the next
// version; the backups stay as they are.
func TestRestoreWithViewerOrCoordinatorKey(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 0, []byte{1}))
	e.clock.Advance(24 * time.Hour)
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 1, []byte{2}))
	list := e.do("GET", "/v2/mailboxes/"+tm.group+"/cloud/backups", tm.viewer, nil).json(t)["backups"].([]any)
	if len(list) != 1 {
		t.Fatalf("backups %v", list)
	}
	id := list[0].(map[string]any)["id"].(string)
	restore := func(key, from string, base int) resp {
		return e.do("POST", "/v2/mailboxes/"+tm.group+"/cloud/restore", key, []byte{9},
			"Rockgel-Cloud-Base", strconv.Itoa(base), "Rockgel-Cloud-Epoch", "1", "Rockgel-Restore-From", from)
	}
	expect(t, 403, restore(tm.viewer, id, 2))
	expect(t, 403, restore(tm.coordinator.key, id, 2))
	expect(t, 403, restore(tm.vendor.key, id, 2))
	expect(t, 404, restore(tm.partner.key, newUUIDForTest(), 2))
	expect(t, 409, restore(tm.partner.key, id, 1))
	r := restore(tm.partner.key, id, 2)
	expect(t, 200, r)
	if r.json(t)["version"] != float64(3) {
		t.Fatalf("restored %s", r.body)
	}
	if got := e.getCloud(tm.coordinator.key, tm.group); !bytes.Equal(got.body, []byte{9}) {
		t.Fatalf("after the restore, the cloud holds %v", got.body)
	}
	if n := len(e.cloudBackupDays(tm.viewer, tm.group)); n != 1 {
		t.Fatalf("%d backups after the restore, want 1", n)
	}
}

// Removing the viewer moves the group to a new group mailbox (R11.6f). The backups move with it; the old
// mailbox, with its copy, is deleted, and the removed viewer's key is forgotten.
func TestReadCloudWithRemovedViewerKey(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 0, []byte{1}))
	e.clock.Advance(24 * time.Hour)
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 1, []byte{2}))
	e.clock.Advance(24 * time.Hour) // day 2's copy is now finished too, and is backed up by the move

	group2 := newID()
	move := func(key, to, from string) resp {
		return e.do("POST", "/v2/mailboxes/"+to+"/cloud/move", key, `{"from":"`+from+`"}`)
	}
	expect(t, 201, e.mailbox(tm.partner.key, group2, "group"))
	expect(t, 204, e.grantAccount(tm.partner.key, group2, tm.coordinator, "writer"))
	expect(t, 403, move(tm.coordinator.key, group2, tm.group)) // a writer, not an owner of both
	expect(t, 404, move(tm.partner.key, group2, newID()))
	expect(t, 409, move(tm.partner.key, group2, tm.vendorBox))
	expect(t, 400, move(tm.partner.key, group2, group2))
	expect(t, 400, move(tm.partner.key, group2, "short"))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+group2+"/cloud", tm.partner.key, []byte{3},
		"Rockgel-Cloud-Base", "0", "Rockgel-Cloud-Epoch", "2"))
	expect(t, 204, move(tm.partner.key, group2, tm.group))
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+tm.group, tm.partner.key, nil))

	expect(t, 401, e.getCloud(tm.viewer, group2))
	expect(t, 401, e.getCloud(tm.viewer, tm.group))
	if got := e.cloudBackupDays(tm.coordinator.key, group2); len(got) != 2 {
		t.Fatalf("moved backups %v, want 2", got)
	}
	list := e.do("GET", "/v2/mailboxes/"+group2+"/cloud/backups", tm.partner.key, nil).json(t)["backups"].([]any)
	newest := list[0].(map[string]any)
	dl := e.do("GET", "/v2/mailboxes/"+group2+"/cloud/backups/"+newest["id"].(string), tm.partner.key, nil)
	if !bytes.Equal(dl.body, []byte{2}) || newest["epoch"] != float64(1) {
		t.Fatalf("the moved backup holds %v, epoch %v", dl.body, newest["epoch"])
	}
	if r := e.getCloud(tm.coordinator.key, group2); !bytes.Equal(r.body, []byte{3}) || r.header.Get("Rockgel-Cloud-Epoch") != "2" {
		t.Fatal("the new mailbox's copy changed")
	}
	if n := e.count("pg_largeobject_metadata"); n != 3 {
		t.Fatalf("%d stored copies, want 3 (two backups and the new copy)", n)
	}
	// Deleting the group mailbox deletes its team cloud and backups (R11.7i).
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+group2, tm.partner.key, nil))
	if e.count("team_clouds") != 0 || e.count("team_cloud_backups") != 0 || e.count("pg_largeobject_metadata") != 0 {
		t.Fatal("team cloud data outlived its mailbox")
	}
}

func TestFetchMailboxWithRightKey(t *testing.T) {
	e := newEnv(t, 0)
	partner, mailbox := e.newAccount("JaneDoe88"), newID()
	expect(t, 201, e.mailbox(partner.key, mailbox, "group"))
	payload := randomBytes(200)
	expect(t, 201, e.send(partner.key, mailbox, payload))
	r := e.do("GET", "/v2/mailboxes/"+mailbox+"/messages", partner.key, nil)
	expect(t, 200, r)
	msgs := r.json(t)["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("%d messages", len(msgs))
	}
	m := msgs[0].(map[string]any)
	if len(m) != 2 { // seq and body only: no sender, no time
		t.Fatalf("message fields %v", m)
	}
	body, _ := base64.RawURLEncoding.DecodeString(m["body"].(string))
	if !bytes.Equal(body, payload) {
		t.Fatal("body differs")
	}
}

// After a member is removed, a removed account gets 403 and a removed viewer's key 401.
func TestOldKeyAfterMemberRemoved(t *testing.T) {
	e := newEnv(t, 0)
	partner, coordinator, vendor := e.newAccount("JaneDoe88"), e.newAccount("Coord"), e.newAccount("PhotoCo")
	viewer := newKey()
	group, vendorBox := newID(), newID()
	e.mailbox(partner.key, group, "group")
	expect(t, 204, e.grantAccount(partner.key, group, coordinator, "writer"))
	expect(t, 204, e.grantKey(partner.key, group, viewer, "reader"))
	e.mailbox(partner.key, vendorBox, "vendor")
	expect(t, 204, e.grantAccount(partner.key, vendorBox, coordinator, "owner"))
	expect(t, 204, e.grantAccount(partner.key, vendorBox, vendor, "reader"))
	expect(t, 200, e.do("GET", "/v2/mailboxes/"+group+"/messages", viewer, nil))

	// Remove the viewer and the coordinator: a new mailbox for those who stay, then the old one goes (R11.6f).
	newBox := newID()
	e.mailbox(partner.key, newBox, "group")
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+group, partner.key, nil))

	expect(t, 401, e.do("GET", "/v2/mailboxes/"+group+"/messages", viewer, nil))
	expect(t, 401, e.do("GET", "/v2/mailboxes/"+newBox+"/messages", viewer, nil))
	expect(t, 403, e.do("GET", "/v2/mailboxes/"+newBox+"/messages", coordinator.key, nil))
	expect(t, 200, e.do("GET", "/v2/mailboxes/"+vendorBox+"/messages", vendor.key, nil))
}

func TestInviteUsedOrExpired(t *testing.T) {
	e := newEnv(t, 0)
	partner := e.newAccount("JaneDoe88")
	used, old := newID(), newID()
	for _, tok := range []string{used, old} {
		expect(t, 201, e.do("POST", "/v2/invites", partner.key, `{"token":"`+tok+`"}`))
	}
	request := func(tok string) resp { return e.do("POST", "/v2/invites/"+tok+"/request", "", randomBytes(64)) }
	expect(t, 202, request(used))
	expect(t, 410, request(used))
	e.clock.Advance(72*time.Hour + time.Second)
	expect(t, 410, request(old))
	expect(t, 410, request(newID())) // never existed: same answer
}

func TestVendorKeyOnGroupMailbox(t *testing.T) {
	e := newEnv(t, 0)
	partner, vendor := e.newAccount("JaneDoe88"), e.newAccount("PhotoCo")
	group, vendorBox := newID(), newID()
	e.mailbox(partner.key, group, "group")
	e.mailbox(partner.key, vendorBox, "vendor")
	e.grantAccount(partner.key, vendorBox, vendor, "reader")
	expect(t, 403, e.do("GET", "/v2/mailboxes/"+group+"/messages", vendor.key, nil))
	// A vendor can read, but not write, their own mailbox.
	expect(t, 200, e.do("GET", "/v2/mailboxes/"+vendorBox+"/messages", vendor.key, nil))
	expect(t, 403, e.send(vendor.key, vendorBox, []byte{1}))
}

func TestUsernameTakenInAnyCase(t *testing.T) {
	e := newEnv(t, 0)
	e.newAccount("JaneDoe88")
	a := &testAccount{username: "janedoe88", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
	expect(t, 409, e.do("POST", "/v2/accounts", "", e.createAccountBody(a)))
	for _, bad := range []string{"ab", "has space", "émile", strings.Repeat("a", 31)} {
		a := &testAccount{username: bad, loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
		expect(t, 400, e.do("POST", "/v2/accounts", "", e.createAccountBody(a)))
	}
}

func TestAccountNeedsProofOfWork(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, PowBits: 16})
	a := &testAccount{username: "JaneDoe88", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
	body := e.createAccountBody(a)
	// A real challenge with a counter that doesn't meet it, and a challenge the server never gave.
	ch := e.do("GET", "/v2/accounts/challenge", "", nil).json(t)["challenge"].(string)
	noWork := fmt.Sprintf(`{"username":"JaneDoe88","challenge":%q,"counter":%q,"loginKeyHash":%q,"recoveryKeyHash":%q,`+
		`"wrappedByPassword":%q,"wrappedByRecovery":%q,"keyring":%q,"device":%s}`, ch, encode(make([]byte, 8)),
		hashOf(a.loginKey), hashOf(a.recoveryKey), encode(randomBytes(60)), encode(randomBytes(60)),
		encode(randomBytes(500)), deviceJSON(a.device, a.key, "Pixel 8"))
	if c, _ := decode(ch, 16); powOK(c, make([]byte, 8), 16) {
		t.Skip("counter 0 happens to meet the challenge")
	}
	expect(t, 403, e.do("POST", "/v2/accounts", "", noWork))
	expect(t, 403, e.do("POST", "/v2/accounts", "", strings.Replace(body, `"challenge":"`, `"challenge":"A`, 1)))
	expect(t, 201, e.do("POST", "/v2/accounts", "", body))
	// A challenge works once, and expires after 10 minutes.
	expect(t, 403, e.do("POST", "/v2/accounts", "", strings.Replace(strings.Replace(body, "JaneDoe88", "Other", 1),
		hashOf(a.key), hashOf(newKey()), 1)))
	b := &testAccount{username: "Other", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
	late := e.createAccountBody(b)
	e.clock.Advance(ChallengeTTL)
	expect(t, 403, e.do("POST", "/v2/accounts", "", late))
}

func TestSixthAccountFromOneAddress(t *testing.T) {
	if AccountsPerIPHour != 5 {
		t.Fatalf("limit is %d, want 5", AccountsPerIPHour)
	}
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, AccountsPerIPHour: AccountsPerIPHour})
	for i := 0; i < 5; i++ {
		e.newAccount(fmt.Sprintf("user%d", i))
	}
	a := &testAccount{username: "user5", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
	expect(t, 429, e.do("POST", "/v2/accounts", "", e.createAccountBody(a)))
	e.clock.Advance(time.Hour)
	expect(t, 201, e.do("POST", "/v2/accounts", "", e.createAccountBody(a)))
}

func signInBody(username, loginKey, deviceKey string) string {
	return fmt.Sprintf(`{"username":%q,"loginKey":%q,"device":%s}`, username, loginKey, deviceJSON(newReader(), deviceKey, "Tablet"))
}

func TestWrongPasswordAndUnknownUserLookAlike(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	wrong := e.do("POST", "/v2/sessions", "", signInBody(a.username, newKey(), newKey()))
	unknown := e.do("POST", "/v2/sessions", "", signInBody("nobody", newKey(), newKey()))
	expect(t, 401, wrong)
	expect(t, 401, unknown)
	if !bytes.Equal(wrong.body, unknown.body) {
		t.Fatalf("answers differ: %s / %s", wrong.body, unknown.body)
	}
}

func TestEleventhFailedSignIn(t *testing.T) {
	if FailedSignInsPerHour != 10 {
		t.Fatalf("limit is %d, want 10", FailedSignInsPerHour)
	}
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	for i := 0; i < 10; i++ {
		expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(a.username, newKey(), newKey())))
	}
	// Even the right password waits until the hour is over.
	expect(t, 429, e.do("POST", "/v2/sessions", "", signInBody("janedoe88", a.loginKey, newKey())))
	e.clock.Advance(time.Hour)
	expect(t, 201, e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey())))
}

func TestSignInsPerAddress(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, SignInsPerIPMinute: SignInsPerIPMinute})
	for i := 0; i < SignInsPerIPMinute; i++ {
		expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(fmt.Sprintf("user%d", i), newKey(), newKey())))
	}
	expect(t, 429, e.do("POST", "/v2/sessions", "", signInBody("another", newKey(), newKey())))
}

func TestSignInWithApproval(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	expect(t, 204, e.do("PUT", "/v2/account/settings", a.key, `{"requireApproval":true}`))
	tablet := newKey()
	r := e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, tablet))
	expect(t, 202, r)
	pending := r.json(t)
	code := pending["code"].(string)
	if len(code) != 6 {
		t.Fatalf("code %q", code)
	}
	wait := "/v2/sessions/" + pending["approval"].(string)
	expect(t, 202, e.do("GET", wait, "", nil))
	expect(t, 401, e.do("GET", "/v2/account", tablet, nil)) // not signed in yet

	list := e.do("GET", "/v2/account/approvals", a.key, nil).json(t)["approvals"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["code"] != code || list[0].(map[string]any)["name"] != "Tablet" {
		t.Fatalf("approvals %v", list)
	}
	id := list[0].(map[string]any)["id"].(string)
	expect(t, 204, e.do("POST", "/v2/account/approvals/"+id, a.key, `{"approve":true}`))
	done := e.do("GET", wait, "", nil)
	expect(t, 201, done)
	if done.json(t)["wrappedByPassword"] == nil {
		t.Fatal("no wrapped account key")
	}
	expect(t, 200, e.do("GET", "/v2/account", tablet, nil))
	expect(t, 410, e.do("GET", wait, "", nil)) // used

	// Declined, and expired.
	r = e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey()))
	wait = "/v2/sessions/" + r.json(t)["approval"].(string)
	id = e.do("GET", "/v2/account/approvals", a.key, nil).json(t)["approvals"].([]any)[0].(map[string]any)["id"].(string)
	expect(t, 204, e.do("POST", "/v2/account/approvals/"+id, a.key, `{"approve":false}`))
	expect(t, 410, e.do("GET", wait, "", nil))
	r = e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey()))
	wait = "/v2/sessions/" + r.json(t)["approval"].(string)
	e.clock.Advance(ApprovalTTL)
	expect(t, 410, e.do("GET", wait, "", nil))

	// The recovery code needs no approval.
	r = e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"recoveryLoginKey":%q,"device":%s}`,
		a.username, a.recoveryKey, deviceJSON(newReader(), newKey(), "New phone")))
	expect(t, 201, r)
	if r.json(t)["wrappedByRecovery"] == nil {
		t.Fatal("no account key wrapped by the recovery code")
	}

	// Turning approval off needs the password.
	expect(t, 401, e.do("PUT", "/v2/account/settings", a.key, `{"requireApproval":false}`))
	expect(t, 204, e.do("PUT", "/v2/account/settings", a.key, `{"requireApproval":false,"currentLoginKey":"`+a.loginKey+`"}`))
}

func TestSignedOutOrDeletedKey(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	tablet, tabletID := e.signIn(a)
	phone, _ := e.signIn(a)
	expect(t, 401, e.do("DELETE", "/v2/account/devices/"+tabletID, a.key, `{"currentLoginKey":"`+newKey()+`"}`))
	expect(t, 204, e.do("DELETE", "/v2/account/devices/"+tabletID, a.key, `{"currentLoginKey":"`+a.loginKey+`"}`))
	expect(t, 401, e.do("GET", "/v2/account", tablet, nil))
	expect(t, 204, e.do("DELETE", "/v2/sessions/self", phone, nil))
	expect(t, 401, e.do("GET", "/v2/account", phone, nil))
	expect(t, 204, e.do("DELETE", "/v2/account", a.key, `{"currentLoginKey":"`+a.loginKey+`"}`))
	expect(t, 401, e.do("GET", "/v2/account", a.key, nil))
	expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey())))
}

func TestViewerKeyCantBeGroupOwner(t *testing.T) {
	e := newEnv(t, 0)
	partner, coordinator := e.newAccount("JaneDoe88"), e.newAccount("Coord")
	group, vendorBox, inbox := newID(), newID(), newID()
	e.mailbox(partner.key, group, "group")
	e.mailbox(partner.key, vendorBox, "vendor")
	viewer := newKey()
	expect(t, 409, e.grantKey(partner.key, group, viewer, "owner"))
	expect(t, 409, e.grantKey(partner.key, group, viewer, "writer"))
	expect(t, 409, e.grantKey(partner.key, vendorBox, viewer, "reader"))
	expect(t, 409, e.grantAccount(partner.key, vendorBox, coordinator, "writer"))
	expect(t, 409, e.grantKey(partner.key, group, coordinator.key, "reader")) // an account's device key
	expect(t, 204, e.grantKey(partner.key, group, viewer, "reader"))
	// An inbox takes only send keys.
	expect(t, 201, e.mailbox(partner.key, inbox, "inbox"))
	expect(t, 409, e.grantAccount(partner.key, inbox, coordinator, "owner"))
	expect(t, 204, e.grantKey(partner.key, inbox, newKey(), "sender"))
	expect(t, 409, e.mailbox(partner.key, newID(), "inbox")) // one inbox per account
	// A viewer's device key can't make a group or vendor mailbox, or use account calls.
	expect(t, 403, e.mailbox(viewer, newID(), "group"))
	expect(t, 403, e.do("GET", "/v2/account", viewer, nil))
	expect(t, 403, e.do("POST", "/v2/invites", viewer, `{"token":"`+newID()+`"}`))
}

func TestKeyringFromAnOlderVersion(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	tablet, _ := e.signIn(a)
	put := func(key string, base int) resp {
		return e.do("PUT", "/v2/account/keyring", key, fmt.Sprintf(`{"keyring":%q,"baseVersion":%d}`, encode(randomBytes(100)), base))
	}
	r := put(a.key, 1)
	expect(t, 200, r)
	if r.json(t)["keyringVersion"] != float64(2) {
		t.Fatalf("version %v", r.json(t))
	}
	conflict := put(tablet, 1)
	expect(t, 409, conflict)
	if conflict.json(t)["keyringVersion"] != float64(2) {
		t.Fatalf("conflict %s", conflict.body)
	}
	got := e.do("GET", "/v2/account/keyring", tablet, nil).json(t)
	if got["keyringVersion"] != float64(2) {
		t.Fatalf("keyring %v", got)
	}
	expect(t, 200, put(tablet, 2))
	expect(t, 413, e.do("PUT", "/v2/account/keyring", a.key, fmt.Sprintf(`{"keyring":%q,"baseVersion":3}`, encode(randomBytes(MaxKeyringBytes+1)))))
}

func TestChangePasswordNeedsProof(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	tablet, _ := e.signIn(a)
	newLogin := newKey()
	body := func(proof string) string {
		return fmt.Sprintf(`{%s"newLoginKeyHash":%q,"wrappedByPassword":%q}`, proof, hashOf(newLogin), encode(randomBytes(60)))
	}
	expect(t, 401, e.do("PUT", "/v2/account/password", a.key, body("")))
	expect(t, 401, e.do("PUT", "/v2/account/password", a.key, body(`"currentLoginKey":"`+newKey()+`",`)))
	// With the recovery code instead of the password.
	expect(t, 204, e.do("PUT", "/v2/account/password", a.key, body(`"recoveryLoginKey":"`+a.recoveryKey+`",`)))
	expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey())))
	expect(t, 201, e.do("POST", "/v2/sessions", "", signInBody(a.username, newLogin, newKey())))
	expect(t, 200, e.do("GET", "/v2/account", tablet, nil)) // other devices stay signed in
	// Replacing the recovery code needs the password.
	rec := fmt.Sprintf(`{"currentLoginKey":%q,"recoveryKeyHash":%q,"wrappedByRecovery":%q}`, newLogin, hashOf(newKey()), encode(randomBytes(60)))
	expect(t, 204, e.do("PUT", "/v2/account/recovery", a.key, rec))
	expect(t, 401, e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"recoveryLoginKey":%q,"device":%s}`,
		a.username, a.recoveryKey, deviceJSON(newReader(), newKey(), "x"))))
}

// Flows beyond Table 4.7.

func TestAccountAndDevices(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, ClientIPHeader: "X-Real-IP"})
	a := e.newAccount("JaneDoe88")
	e.clock.Advance(time.Second)
	r := e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey()), "X-Real-IP", "203.0.113.7")
	expect(t, 201, r)
	expect(t, 204, e.do("PUT", "/v2/account/devices/self", a.key, `{"name":"Jane's Pixel"}`))
	expect(t, 400, e.do("PUT", "/v2/account/devices/self", a.key, `{"name":"`+strings.Repeat("x", 41)+`"}`))
	acct := e.do("GET", "/v2/account", a.key, nil).json(t)
	if acct["username"] != "JaneDoe88" || acct["requireApproval"] != false {
		t.Fatalf("account %v", acct)
	}
	devices := acct["devices"].([]any)
	if len(devices) != 2 || devices[0].(map[string]any)["name"] != "Jane's Pixel" || devices[0].(map[string]any)["current"] != true ||
		devices[1].(map[string]any)["current"] != false {
		t.Fatalf("devices %v", devices)
	}
	signIns := acct["signIns"].([]any)
	if len(signIns) != 2 || signIns[0].(map[string]any)["ip"] != "203.0.113.7" || signIns[0].(map[string]any)["via"] != "Tablet" {
		t.Fatalf("sign-ins %v", signIns)
	}
	// The sign-in history covers 30 days.
	e.clock.Advance(SignInHistory + time.Minute)
	if n := len(e.do("GET", "/v2/account", a.key, nil).json(t)["signIns"].([]any)); n != 0 {
		t.Fatalf("%d sign-ins after 30 days", n)
	}
}

func TestTwentyDevices(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	for i := 1; i < MaxDevices; i++ {
		e.signIn(a)
	}
	expect(t, 409, e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey())))
	expect(t, 409, e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, a.key))) // a key in use
}

func TestMembersAndReaders(t *testing.T) {
	e := newEnv(t, 0)
	jane, sam := e.newAccount("JaneDoe88"), e.newAccount("SamR")
	samTablet, samTabletID := e.signIn(sam)
	viewer := newKey()
	group := newID()
	e.mailbox(jane.key, group, "group")
	e.grantAccount(jane.key, group, sam, "owner")
	e.grantKey(jane.key, group, viewer, "reader")
	m := e.do("GET", "/v2/mailboxes/"+group+"/members", viewer, nil)
	expect(t, 200, m)
	list := m.json(t)
	accounts := list["accounts"].([]any)
	if len(accounts) != 2 || accounts[1].(map[string]any)["username"] != "SamR" ||
		len(accounts[1].(map[string]any)["devices"].([]any)) != 2 || len(list["keys"].([]any)) != 1 {
		t.Fatalf("members %s", m.body)
	}

	// Jane registers a reader for Sam's tablet; messages wait for it until the tablet is signed out.
	reader := newReader()
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+group+"/readers/"+reader, jane.key,
		fmt.Sprintf(`{"accountId":%q,"deviceId":%q}`, sam.id, samTabletID)))
	expect(t, 403, e.do("PUT", "/v2/mailboxes/"+group+"/readers/"+newReader(), viewer, fmt.Sprintf(`{"keyHash":%q}`, hashOf(viewer))))
	expect(t, 409, e.do("PUT", "/v2/mailboxes/"+group+"/readers/"+newReader(), jane.key, fmt.Sprintf(`{"keyHash":%q}`, hashOf(newKey()))))
	janeReader := newReader()
	e.do("PUT", "/v2/mailboxes/"+group+"/readers/"+janeReader, jane.key, nil)
	e.send(jane.key, group, []byte{1})
	expect(t, 204, e.do("POST", "/v2/mailboxes/"+group+"/ack", jane.key, `{"reader":"`+janeReader+`","upTo":1}`))
	if e.count("messages") != 1 {
		t.Fatal("message not kept for the tablet")
	}
	expect(t, 204, e.do("DELETE", "/v2/sessions/self", samTablet, nil))
	if e.count("messages") != 0 || e.count("mailbox_readers") != 1 {
		t.Fatal("the signed-out tablet's reader and messages remain")
	}
	accounts = e.do("GET", "/v2/mailboxes/"+group+"/members", jane.key, nil).json(t)["accounts"].([]any)
	if len(accounts[1].(map[string]any)["devices"].([]any)) != 1 {
		t.Fatalf("the signed-out device is still listed: %v", accounts)
	}
}

func TestDeletingAnAccount(t *testing.T) {
	e := newEnv(t, 0)
	jane, sam, vendor := e.newAccount("JaneDoe88"), e.newAccount("SamR"), e.newAccount("PhotoCo")
	group, vendorBox, inbox, solo := newID(), newID(), newID(), newID()
	e.mailbox(jane.key, group, "group")
	e.grantAccount(jane.key, group, sam, "owner")
	e.mailbox(jane.key, vendorBox, "vendor")
	e.grantAccount(jane.key, vendorBox, vendor, "reader")
	e.mailbox(sam.key, inbox, "inbox")
	e.mailbox(sam.key, solo, "group") // owned by Sam alone
	e.putCloud(sam.key, solo, 0, []byte{1})
	e.do("POST", "/v2/invites", sam.key, `{"token":"`+newID()+`"}`)
	e.do("PUT", "/v2/account/settings", sam.key, `{"requireApproval":true}`)
	e.do("POST", "/v2/sessions", "", signInBody(sam.username, sam.loginKey, newKey()))

	expect(t, 401, e.do("DELETE", "/v2/account", sam.key, `{}`))
	expect(t, 204, e.do("DELETE", "/v2/account", sam.key, `{"currentLoginKey":"`+sam.loginKey+`"}`))
	var n int
	if err := e.pool.QueryRow(t.Context(), `
		SELECT (SELECT count(*) FROM accounts WHERE username = 'SamR') + (SELECT count(*) FROM team_clouds)
		     + (SELECT count(*) FROM invites) + (SELECT count(*) FROM approvals)
		     + (SELECT count(*) FROM access_keys WHERE account_id IS NULL)
		     + (SELECT count(*) FROM pg_largeobject_metadata)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d rows of Sam's data remain", n)
	}
	if e.count("sign_ins") != 2 { // Jane's and the vendor's
		t.Fatalf("%d sign-ins", e.count("sign_ins"))
	}
	for box, want := range map[string]int{group: 200, vendorBox: 200, inbox: 404, solo: 404} {
		if got := e.do("GET", "/v2/mailboxes/"+box+"/messages", jane.key, nil).status; got != want {
			t.Errorf("mailbox: %d, want %d", got, want)
		}
	}
	// The username is free again.
	e.newAccount("samr")
}

func TestInviteFlow(t *testing.T) {
	e := newEnv(t, 0)
	partner := e.newAccount("JaneDoe88")
	tok := newID()
	e.do("POST", "/v2/invites", partner.key, `{"token":"`+tok+`"}`)

	expect(t, 202, e.do("GET", "/v2/invites/"+tok+"/response", "", nil))
	expect(t, 409, e.do("POST", "/v2/invites/"+tok+"/approve", partner.key, []byte{1}))

	joinRequest := randomBytes(100)
	e.do("POST", "/v2/invites/"+tok+"/request", "", joinRequest)
	st := e.do("GET", "/v2/invites/"+tok, partner.key, nil).json(t)
	if st["state"] != "requested" {
		t.Fatalf("state %v", st["state"])
	}
	jr, _ := base64.RawURLEncoding.DecodeString(st["joinRequest"].(string))
	if !bytes.Equal(jr, joinRequest) {
		t.Fatal("join request differs")
	}

	// Another device, even of the same account, can't approve: only the one that made the invite.
	tablet, _ := e.signIn(partner)
	expect(t, 403, e.do("POST", "/v2/invites/"+tok+"/approve", tablet, []byte{1}))

	welcome := randomBytes(300)
	expect(t, 204, e.do("POST", "/v2/invites/"+tok+"/approve", partner.key, welcome))
	answer := e.do("GET", "/v2/invites/"+tok+"/response", "", nil)
	expect(t, 200, answer)
	if !bytes.Equal(answer.body, welcome) {
		t.Fatal("welcome differs")
	}
	expect(t, 204, e.do("DELETE", "/v2/invites/"+tok+"/response", "", nil)) // the joiner has it: used
	expect(t, 410, e.do("GET", "/v2/invites/"+tok+"/response", "", nil))
	if e.count("invites") != 0 {
		t.Fatal("a used invite was kept")
	}
}

// Each invite step can be repeated when its answer is lost, without letting the invite work twice.
func TestInviteRetries(t *testing.T) {
	e := newEnv(t, 0)
	partner := e.newAccount("JaneDoe88").key
	tok := newID()
	e.do("POST", "/v2/invites", partner, `{"token":"`+tok+`"}`)
	path := "/v2/invites/" + tok

	joinRequest := randomBytes(100)
	expect(t, 202, e.do("POST", path+"/request", "", joinRequest))
	expect(t, 202, e.do("POST", path+"/request", "", joinRequest)) // the same request again
	expect(t, 410, e.do("POST", path+"/request", "", randomBytes(100)))
	expect(t, 409, e.do("DELETE", path+"/response", "", nil)) // nothing to confirm yet

	welcome := randomBytes(300)
	expect(t, 204, e.do("POST", path+"/approve", partner, welcome))
	expect(t, 204, e.do("POST", path+"/approve", partner, welcome)) // the same approval again
	expect(t, 409, e.do("POST", path+"/approve", partner, randomBytes(300)))
	expect(t, 410, e.do("POST", path+"/request", "", joinRequest)) // answered: requests are over

	// The first answer is lost; the joiner asks again and gets the same approval.
	expect(t, 200, e.do("GET", path+"/response", "", nil))
	e.clock.Advance(ApprovalPickupTime - time.Second)
	if again := e.do("GET", path+"/response", "", nil); again.status != 200 || !bytes.Equal(again.body, welcome) {
		t.Fatalf("second collection: %d", again.status)
	}
	// A device that never confirms: the approval goes an hour after it was first collected.
	e.clock.Advance(time.Second)
	expect(t, 410, e.do("GET", path+"/response", "", nil))
	expect(t, 410, e.do("DELETE", path+"/response", "", nil))
	if _, err := Cleanup(context.Background(), e.pool, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if e.count("invites") != 0 {
		t.Fatal("the clean-up kept a collected approval past the hour")
	}
}

func TestDeclinedAndCancelledInvitesEnd(t *testing.T) {
	e := newEnv(t, 0)
	partner := e.newAccount("JaneDoe88").key
	a, b := newID(), newID()
	for _, tok := range []string{a, b} {
		e.do("POST", "/v2/invites", partner, `{"token":"`+tok+`"}`)
	}
	e.do("POST", "/v2/invites/"+a+"/request", "", []byte{1})
	expect(t, 204, e.do("POST", "/v2/invites/"+a+"/decline", partner, nil))
	expect(t, 410, e.do("GET", "/v2/invites/"+a+"/response", "", nil))
	expect(t, 410, e.do("POST", "/v2/invites/"+a+"/request", "", []byte{1}))
	expect(t, 204, e.do("DELETE", "/v2/invites/"+b, partner, nil))
	expect(t, 410, e.do("POST", "/v2/invites/"+b+"/request", "", []byte{1}))
}

func TestMessagesDeletedOnceEveryReaderAcks(t *testing.T) {
	e := newEnv(t, 0)
	partner, box := e.newAccount("JaneDoe88"), newID()
	tablet, _ := e.signIn(partner)
	e.mailbox(partner.key, box, "group")
	phoneA, phoneB := newReader(), newReader()
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+phoneA, partner.key, nil))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+phoneB, tablet, nil))
	for i := 0; i < 3; i++ {
		e.send(partner.key, box, []byte{byte(i)})
	}
	ack := func(rd string, upTo int) resp { // each reader is acknowledged by its own device
		key := partner.key
		if rd == phoneB {
			key = tablet
		}
		return e.do("POST", "/v2/mailboxes/"+box+"/ack", key, fmt.Sprintf(`{"reader":"%s","upTo":%d}`, rd, upTo))
	}
	count := func() int {
		return len(e.do("GET", "/v2/mailboxes/"+box+"/messages", partner.key, nil).json(t)["messages"].([]any))
	}

	expect(t, 204, ack(phoneA, 3))
	if count() != 3 {
		t.Fatal("deleted before every reader acked")
	}
	ack(phoneB, 2)
	if count() != 1 {
		t.Fatal("want 1 left")
	}
	ack(phoneB, 99) // clamped to what exists
	if count() != 0 {
		t.Fatal("want none left")
	}
	if seq := e.send(partner.key, box, []byte{9}).json(t)["seq"].(float64); seq != 4 {
		t.Fatalf("next seq %v, want 4", seq)
	}
}

func TestWriterCannotManage(t *testing.T) {
	e := newEnv(t, 0)
	partner, coordinator, box := e.newAccount("JaneDoe88"), e.newAccount("Coord"), newID()
	e.mailbox(partner.key, box, "group")
	e.grantAccount(partner.key, box, coordinator, "writer")
	expect(t, 201, e.send(coordinator.key, box, []byte{1}))
	expect(t, 200, e.do("GET", "/v2/mailboxes/"+box+"/messages", coordinator.key, nil))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+newReader(), coordinator.key, nil))
	expect(t, 403, e.do("DELETE", "/v2/mailboxes/"+box+"/grants/accounts/"+partner.id, coordinator.key, nil))
	expect(t, 403, e.grantKey(coordinator.key, box, newKey(), "reader"))
	expect(t, 403, e.do("DELETE", "/v2/mailboxes/"+box, coordinator.key, nil))
	expect(t, 409, e.do("DELETE", "/v2/mailboxes/"+box+"/grants/accounts/"+partner.id, partner.key, nil)) // last owner
}

func TestViewerInbox(t *testing.T) {
	e := newEnv(t, 0)
	partner := e.newAccount("JaneDoe88")
	viewer, sendKey, inbox := newKey(), newKey(), newID()
	expect(t, 201, e.mailbox(viewer, inbox, "inbox"))
	expect(t, 200, e.mailbox(viewer, inbox, "inbox")) // a retry
	expect(t, 409, e.mailbox(partner.key, inbox, "inbox"))
	expect(t, 204, e.grantKey(viewer, inbox, sendKey, "sender"))
	expect(t, 201, e.send(sendKey, inbox, []byte{1}))
	expect(t, 403, e.do("GET", "/v2/mailboxes/"+inbox+"/messages", sendKey, nil))
	expect(t, 200, e.do("GET", "/v2/mailboxes/"+inbox+"/messages", viewer, nil))
}

func TestInfo(t *testing.T) {
	e := newEnv(t, 0)
	info := e.do("GET", "/v2/info", "", nil).json(t)
	if info["service"] != "rockgel-server" || info["apiVersion"] != float64(2) || info["requestsPerMinute"] != float64(60) ||
		!strings.HasSuffix(info["portal"].(string), "/account") || !strings.HasSuffix(info["privacyPolicy"].(string), "/privacy") ||
		!strings.HasSuffix(info["termsOfUse"].(string), "/terms") {
		t.Fatalf("info %v", info)
	}
	expect(t, 404, e.do("GET", "/v1/info", "", nil))
}

func TestCleanup(t *testing.T) {
	e := newEnv(t, 0)
	e.newAccount("IdleOwner")
	partner, box := e.newAccount("JaneDoe88"), newID()
	e.mailbox(partner.key, box, "group")
	e.putCloud(partner.key, box, 0, []byte{1})
	e.send(partner.key, box, []byte{1})
	e.do("POST", "/v2/invites", partner.key, `{"token":"`+newID()+`"}`)
	e.do("PUT", "/v2/account/settings", partner.key, `{"requireApproval":true}`)
	e.do("POST", "/v2/sessions", "", signInBody(partner.username, partner.loginKey, newKey()))
	run := func(d time.Duration) CleanupReport {
		rep, err := Cleanup(t.Context(), e.pool, e.clock.Now().Add(d))
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rep := run(9 * time.Minute); rep != (CleanupReport{}) || e.count("team_cloud_backups") != 0 {
		t.Fatalf("removed too early: %v", rep)
	}
	run(11 * time.Minute)
	if e.count("approvals") != 0 {
		t.Fatal("an approval outlived 10 minutes")
	}
	run(73 * time.Hour)
	if e.count("invites") != 0 || e.count("messages") != 1 {
		t.Fatal("after 73 hours")
	}
	run(31 * 24 * time.Hour)
	if e.count("messages") != 0 || e.count("sign_ins") != 0 || e.count("team_cloud_backups") != 1 || e.count("mailboxes") != 1 {
		t.Fatal("after 31 days")
	}
	run(5 * 31 * 24 * time.Hour)
	if e.count("access_keys") != 2 || e.count("mailboxes") != 1 {
		t.Fatal("removed before 6 months unused")
	}
	run(7 * 31 * 24 * time.Hour)
	if e.count("access_keys") != 0 || e.count("mailboxes") != 0 || e.count("accounts") != 2 ||
		e.count("team_clouds") != 0 || e.count("team_cloud_backups") != 0 || e.count("pg_largeobject_metadata") != 0 {
		t.Fatal("after 7 months: devices and mailboxes go, with the team cloud and its backups; accounts stay")
	}
	run(11 * 31 * 24 * time.Hour)
	if e.count("accounts") != 2 {
		t.Fatal("an account went before 12 months unused")
	}
	run(13 * 31 * 24 * time.Hour)
	if e.count("accounts") != 0 {
		t.Fatal("after 13 months")
	}
}

// The schema holds nothing identifying beyond what R12 allows: usernames, device names and the IP
// addresses of the sign-in history and pending approvals. No email address or phone number, ever.
func TestNothingIdentifyingInSchema(t *testing.T) {
	e := newEnv(t, 0)
	allowed := map[string]bool{
		"accounts.username": true, "accounts.username_lower": true, "access_keys.device_name": true,
		"sign_ins.ip": true, "approvals.ip": true, "approvals.device_name": true,
		"accounts.wrapped_password": true, // the account key, encrypted with a key from the password
	}
	rows, err := e.pool.Query(t.Context(),
		"SELECT table_name || '.' || column_name FROM information_schema.columns WHERE table_schema = 'public'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		_ = rows.Scan(&c)
		column := strings.SplitN(c, ".", 2)[1]
		words := "_" + column + "_"
		for _, bad := range []string{"_ip_", "name", "email", "phone", "address", "password", "real"} {
			if strings.Contains(words, bad) && !allowed[c] {
				t.Errorf("column %s looks identifying", c)
			}
		}
	}
}
