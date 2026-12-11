// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// One test per row of SRS Table 4.7 (except plain HTTP, which Caddy refuses; see deploy/Caddyfile).

func TestListBackupsWithNoKey(t *testing.T) {
	e := newEnv(t, 0)
	expect(t, 401, e.do("GET", "/v1/backups", "", nil))
}

func TestListBackupsWithWrongKey(t *testing.T) {
	e := newEnv(t, 0)
	expect(t, 201, e.upload(newKey(), []byte{1}))
	expect(t, 401, e.do("GET", "/v1/backups", newKey(), nil))
}

func TestUpload33MiB(t *testing.T) {
	e := newEnv(t, 0)
	expect(t, 413, e.upload(newKey(), make([]byte, 33<<20)))
	if e.count("pg_largeobject_metadata") != 0 {
		t.Fatal("a refused upload left data behind")
	}
}

func TestBackupAtTheLimitRoundTrips(t *testing.T) {
	e := newEnv(t, 0)
	key := newKey()
	data := randomBytes(MaxBackupBytes)
	id := e.upload(key, data).json(t)["id"].(string)
	dl := e.do("GET", "/v1/backups/"+id, key, nil)
	if !bytes.Equal(dl.body, data) {
		t.Fatal("a 32 MiB backup came back different")
	}
}

func TestRateLimit61st(t *testing.T) {
	if RequestsPerMinute != 60 {
		t.Fatalf("limit is %d, want 60", RequestsPerMinute)
	}
	e := newEnv(t, RequestsPerMinute)
	key := newKey()
	e.upload(key, []byte{1}) // request 1
	for i := 0; i < 59; i++ {
		expect(t, 200, e.do("GET", "/v1/backups", key, nil))
	}
	expect(t, 429, e.do("GET", "/v1/backups", key, nil))
	// Another key is not affected, and the next minute starts afresh.
	expect(t, 201, e.upload(newKey(), []byte{1}))
	e.clock.Advance(time.Minute)
	expect(t, 200, e.do("GET", "/v1/backups", key, nil))
}

func TestFourUploadsKeepThreeNewest(t *testing.T) {
	e := newEnv(t, 0)
	key := newKey()
	var ids []string
	for n := 1; n <= BackupsKept+1; n++ {
		e.clock.Advance(24 * time.Hour)
		ids = append(ids, e.upload(key, []byte{byte(n)}).json(t)["id"].(string))
	}
	var listed []string
	for _, b := range e.do("GET", "/v1/backups", key, nil).json(t)["backups"].([]any) {
		listed = append(listed, b.(map[string]any)["id"].(string))
	}
	want := []string{ids[3], ids[2], ids[1]}
	if !reflect.DeepEqual(listed, want) {
		t.Fatalf("listed %v, want %v", listed, want)
	}
	if n := e.count("pg_largeobject_metadata"); n != BackupsKept {
		t.Fatalf("%d stored backups, want %d: the oldest's data must go with its row", n, BackupsKept)
	}
}

func TestDownloadThenDeleteAll(t *testing.T) {
	e := newEnv(t, 0)
	key := newKey()
	data := randomBytes(1000)
	id := e.upload(key, data).json(t)["id"].(string)
	dl := e.do("GET", "/v1/backups/"+id, key, nil)
	expect(t, 200, dl)
	if !bytes.Equal(dl.body, data) || dl.header.Get("Rockgel-Backup-Format") != "1" {
		t.Fatal("download differs")
	}
	expect(t, 204, e.do("DELETE", "/v1/backups", key, nil))
	if got := string(e.do("GET", "/v1/backups", key, nil).body); got != "{\"backups\":[]}\n" {
		t.Fatalf("list after delete: %s", got)
	}
	if e.count("backups") != 0 || e.count("pg_largeobject_metadata") != 0 {
		t.Fatal("backup data remains")
	}
}

func TestFetchMailboxWithRightKey(t *testing.T) {
	e := newEnv(t, 0)
	partner, mailbox := newKey(), newID()
	expect(t, 201, e.do("PUT", "/v1/mailboxes/"+mailbox, partner, nil))
	payload := randomBytes(200)
	expect(t, 201, e.send(partner, mailbox, payload))
	r := e.do("GET", "/v1/mailboxes/"+mailbox+"/messages", partner, nil)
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

func TestOldKeyAfterMemberRemoved(t *testing.T) {
	e := newEnv(t, 0)
	// One key per phone (docs/sync-protocol.md).
	partner, coordinator, viewer, vendor := newKey(), newKey(), newKey(), newKey()
	group, vendorBox := newID(), newID()
	e.do("PUT", "/v1/mailboxes/"+group, partner, nil)
	e.grant(partner, group, coordinator, "writer")
	e.grant(partner, group, viewer, "reader")
	e.do("PUT", "/v1/mailboxes/"+vendorBox, partner, nil)
	e.grant(partner, vendorBox, coordinator, "owner")
	e.grant(partner, vendorBox, vendor, "reader")
	expect(t, 200, e.do("GET", "/v1/mailboxes/"+group+"/messages", viewer, nil))

	// Remove the viewer: a new mailbox for the phones that stay, then the old one is deleted (R11.6f).
	newBox := newID()
	e.do("PUT", "/v1/mailboxes/"+newBox, partner, nil)
	expect(t, 204, e.grant(partner, newBox, coordinator, "writer"))
	expect(t, 204, e.do("DELETE", "/v1/mailboxes/"+group, partner, nil))

	expect(t, 401, e.do("GET", "/v1/mailboxes/"+group+"/messages", viewer, nil))
	expect(t, 401, e.do("GET", "/v1/mailboxes/"+newBox+"/messages", viewer, nil))
	expect(t, 200, e.do("GET", "/v1/mailboxes/"+newBox+"/messages", coordinator, nil))
	expect(t, 200, e.do("GET", "/v1/mailboxes/"+vendorBox+"/messages", vendor, nil))
}

func TestInviteUsedOrExpired(t *testing.T) {
	e := newEnv(t, 0)
	partner := newKey()
	e.do("PUT", "/v1/mailboxes/"+newID(), partner, nil)
	used, old := newID(), newID()
	for _, tok := range []string{used, old} {
		expect(t, 201, e.do("POST", "/v1/invites", partner, `{"token":"`+tok+`"}`))
	}
	request := func(tok string) resp { return e.do("POST", "/v1/invites/"+tok+"/request", "", randomBytes(64)) }
	expect(t, 202, request(used))
	expect(t, 410, request(used))
	e.clock.Advance(72*time.Hour + time.Second)
	expect(t, 410, request(old))
	expect(t, 410, request(newID())) // never existed: same answer
}

func TestVendorKeyOnGroupMailbox(t *testing.T) {
	e := newEnv(t, 0)
	partner, vendor := newKey(), newKey()
	group, vendorBox := newID(), newID()
	e.do("PUT", "/v1/mailboxes/"+group, partner, nil)
	e.do("PUT", "/v1/mailboxes/"+vendorBox, partner, nil)
	e.grant(partner, vendorBox, vendor, "reader")
	expect(t, 403, e.do("GET", "/v1/mailboxes/"+group+"/messages", vendor, nil))
	// A vendor can read, but not write, their own mailbox.
	expect(t, 200, e.do("GET", "/v1/mailboxes/"+vendorBox+"/messages", vendor, nil))
	expect(t, 403, e.send(vendor, vendorBox, []byte{1}))
}

// Flows beyond Table 4.7.

func TestRemovingVendorEndsKey(t *testing.T) {
	e := newEnv(t, 0)
	partner, vendor, box := newKey(), newKey(), newID()
	e.do("PUT", "/v1/mailboxes/"+box, partner, nil)
	e.grant(partner, box, vendor, "reader")
	e.do("DELETE", "/v1/mailboxes/"+box, partner, nil)
	expect(t, 401, e.do("GET", "/v1/mailboxes/"+box+"/messages", vendor, nil))
}

func TestInviteFlow(t *testing.T) {
	e := newEnv(t, 0)
	partner := newKey()
	e.do("PUT", "/v1/mailboxes/"+newID(), partner, nil)
	tok := newID()
	e.do("POST", "/v1/invites", partner, `{"token":"`+tok+`"}`)

	expect(t, 202, e.do("GET", "/v1/invites/"+tok+"/response", "", nil))
	expect(t, 409, e.do("POST", "/v1/invites/"+tok+"/approve", partner, []byte{1}))

	joinRequest := randomBytes(100)
	e.do("POST", "/v1/invites/"+tok+"/request", "", joinRequest)
	st := e.do("GET", "/v1/invites/"+tok, partner, nil).json(t)
	if st["state"] != "requested" {
		t.Fatalf("state %v", st["state"])
	}
	jr, _ := base64.RawURLEncoding.DecodeString(st["joinRequest"].(string))
	if !bytes.Equal(jr, joinRequest) {
		t.Fatal("join request differs")
	}

	stranger := newKey() // another phone's key can't approve
	e.do("PUT", "/v1/mailboxes/"+newID(), stranger, nil)
	expect(t, 403, e.do("POST", "/v1/invites/"+tok+"/approve", stranger, []byte{1}))

	welcome := randomBytes(300)
	expect(t, 204, e.do("POST", "/v1/invites/"+tok+"/approve", partner, welcome))
	answer := e.do("GET", "/v1/invites/"+tok+"/response", "", nil)
	expect(t, 200, answer)
	if !bytes.Equal(answer.body, welcome) {
		t.Fatal("welcome differs")
	}
	expect(t, 204, e.do("DELETE", "/v1/invites/"+tok+"/response", "", nil)) // the joiner has it: used
	expect(t, 410, e.do("GET", "/v1/invites/"+tok+"/response", "", nil))
	if e.count("invites") != 0 {
		t.Fatal("a used invite was kept")
	}
}

// Each invite step can be repeated when its answer is lost, without letting the invite work twice.
func TestInviteRetries(t *testing.T) {
	e := newEnv(t, 0)
	partner := newKey()
	e.do("PUT", "/v1/mailboxes/"+newID(), partner, nil)
	tok := newID()
	e.do("POST", "/v1/invites", partner, `{"token":"`+tok+`"}`)
	path := "/v1/invites/" + tok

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
	// A phone that never confirms: the approval goes an hour after it was first collected.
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
	partner := newKey()
	e.do("PUT", "/v1/mailboxes/"+newID(), partner, nil)
	a, b := newID(), newID()
	for _, tok := range []string{a, b} {
		e.do("POST", "/v1/invites", partner, `{"token":"`+tok+`"}`)
	}
	e.do("POST", "/v1/invites/"+a+"/request", "", []byte{1})
	expect(t, 204, e.do("POST", "/v1/invites/"+a+"/decline", partner, nil))
	expect(t, 410, e.do("GET", "/v1/invites/"+a+"/response", "", nil))
	expect(t, 410, e.do("POST", "/v1/invites/"+a+"/request", "", []byte{1}))
	expect(t, 204, e.do("DELETE", "/v1/invites/"+b, partner, nil))
	expect(t, 410, e.do("POST", "/v1/invites/"+b+"/request", "", []byte{1}))
}

func TestMessagesDeletedOnceEveryReaderAcks(t *testing.T) {
	e := newEnv(t, 0)
	partner, box := newKey(), newID()
	e.do("PUT", "/v1/mailboxes/"+box, partner, nil)
	phoneA, phoneB := newReader(), newReader()
	for _, rd := range []string{phoneA, phoneB} {
		expect(t, 200, e.do("PUT", "/v1/mailboxes/"+box+"/readers/"+rd, partner, nil))
	}
	for i := 0; i < 3; i++ {
		e.send(partner, box, []byte{byte(i)})
	}
	ack := func(rd string, upTo int) resp {
		return e.do("POST", "/v1/mailboxes/"+box+"/ack", partner, fmt.Sprintf(`{"reader":"%s","upTo":%d}`, rd, upTo))
	}
	count := func() int {
		return len(e.do("GET", "/v1/mailboxes/"+box+"/messages", partner, nil).json(t)["messages"].([]any))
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
	if seq := e.send(partner, box, []byte{9}).json(t)["seq"].(float64); seq != 4 {
		t.Fatalf("next seq %v, want 4", seq)
	}
}

func TestWriterCannotManage(t *testing.T) {
	e := newEnv(t, 0)
	partner, coordinator, box := newKey(), newKey(), newID()
	e.do("PUT", "/v1/mailboxes/"+box, partner, nil)
	e.grant(partner, box, coordinator, "writer")
	expect(t, 201, e.send(coordinator, box, []byte{1}))
	expect(t, 200, e.do("GET", "/v1/mailboxes/"+box+"/messages", coordinator, nil))
	expect(t, 200, e.do("PUT", "/v1/mailboxes/"+box+"/readers/"+newReader(), coordinator, nil))
	expect(t, 403, e.do("DELETE", "/v1/mailboxes/"+box+"/grants/"+hashOf(partner), coordinator, nil))
	expect(t, 403, e.grant(coordinator, box, newKey(), "owner"))
	expect(t, 403, e.do("DELETE", "/v1/mailboxes/"+box, coordinator, nil))
}

func TestBackupAndSyncKeysDontMix(t *testing.T) {
	e := newEnv(t, 0)
	key := newKey()
	e.upload(key, []byte{1})
	expect(t, 403, e.do("PUT", "/v1/mailboxes/"+newID(), key, nil))
	sync := newKey()
	e.do("PUT", "/v1/mailboxes/"+newID(), sync, nil)
	expect(t, 403, e.do("GET", "/v1/backups", sync, nil))
}

func TestInfo(t *testing.T) {
	e := newEnv(t, 0)
	info := e.do("GET", "/v1/info", "", nil).json(t)
	if info["service"] != "rockgel-server" || info["apiVersion"] != float64(APIVersion) || info["requestsPerMinute"] != float64(60) {
		t.Fatalf("info %v", info)
	}
}

func TestCleanup(t *testing.T) {
	e := newEnv(t, 0)
	e.upload(newKey(), []byte{1})
	partner, box := newKey(), newID()
	e.do("PUT", "/v1/mailboxes/"+box, partner, nil)
	e.send(partner, box, []byte{1})
	e.do("POST", "/v1/invites", partner, `{"token":"`+newID()+`"}`)
	run := func(d time.Duration) CleanupReport {
		rep, err := Cleanup(t.Context(), e.pool, e.clock.Now().Add(d))
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rep := run(71 * time.Hour); rep != (CleanupReport{}) {
		t.Fatalf("removed too early: %v", rep)
	}
	run(73 * time.Hour)
	if e.count("invites") != 0 || e.count("messages") != 1 {
		t.Fatal("after 73 hours")
	}
	run(31 * 24 * time.Hour)
	if e.count("messages") != 0 || e.count("backups") != 1 || e.count("mailboxes") != 1 {
		t.Fatal("after 31 days")
	}
	run(5 * 31 * 24 * time.Hour)
	if e.count("backups") != 1 || e.count("mailboxes") != 1 {
		t.Fatal("removed before 6 months unused")
	}
	run(7 * 31 * 24 * time.Hour)
	if e.count("backups") != 0 || e.count("pg_largeobject_metadata") != 0 || e.count("mailboxes") != 0 || e.count("access_keys") != 0 {
		t.Fatal("after 7 months")
	}
}

func TestNothingIdentifyingInSchema(t *testing.T) {
	e := newEnv(t, 0)
	rows, err := e.pool.Query(t.Context(),
		"SELECT table_name || '.' || column_name FROM information_schema.columns WHERE table_schema = 'public'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		_ = rows.Scan(&c)
		for _, bad := range []string{"ip", "name", "email", "phone"} {
			if bytes.Contains([]byte(c), []byte(bad)) {
				t.Errorf("column %s looks identifying", c)
			}
		}
	}
}
