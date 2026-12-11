// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"testing"
	"time"
)

// cleanupAt runs the clean-up at the test clock's time.
func (e *testEnv) cleanupAt() CleanupReport {
	e.t.Helper()
	rep, err := Cleanup(context.Background(), e.pool, e.clock.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return rep
}

func (e *testEnv) readerCount(mailbox string) int {
	e.t.Helper()
	id, _ := decode(mailbox, 32)
	var n int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM mailbox_readers WHERE mailbox_id = $1", id).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// An inbox send key is used only when someone sends a new group secret, which may not happen for the whole
// of a long engagement. While its inbox is in use, the key must stay, or the first removal can't reach that
// member. A viewer key nobody uses still goes after 6 months.
func TestInboxSendKeyOutlivesQuietMonths(t *testing.T) {
	e := newEnv(t, 0)
	partner := e.newAccount("JaneDoe88")
	inbox, group := newID(), newID()
	expect(t, 201, e.mailbox(partner.key, inbox, "inbox"))
	expect(t, 201, e.mailbox(partner.key, group, "group"))
	sendKey, idleViewer := newKey(), newKey()
	expect(t, 204, e.grantKey(partner.key, inbox, sendKey, "sender"))
	expect(t, 204, e.grantKey(partner.key, group, idleViewer, "reader"))
	for month := 0; month < 8; month++ {
		e.clock.Advance(31 * 24 * time.Hour)
		expect(t, 200, e.do("GET", "/v2/mailboxes/"+inbox+"/messages", partner.key, nil))
		expect(t, 200, e.do("GET", "/v2/mailboxes/"+group+"/messages", partner.key, nil))
		e.cleanupAt()
	}
	expect(t, 201, e.send(sendKey, inbox, []byte("rekey")))
	expect(t, 401, e.do("GET", "/v2/mailboxes/"+group+"/messages", idleViewer, nil))
}

// Revoking an account's or a key's grant also drops that member's readers there, so messages don't wait 30
// days for devices that can no longer fetch them (e.g. a removed partner on a vendor mailbox).
func TestRevokeDropsReaders(t *testing.T) {
	e := newEnv(t, 0)
	partner, vendor := e.newAccount("JaneDoe88"), e.newAccount("Florist")
	box := newID()
	expect(t, 201, e.mailbox(partner.key, box, "group"))
	expect(t, 204, e.grantAccount(partner.key, box, vendor, "reader"))
	viewer := newKey()
	expect(t, 201, e.mailbox(viewer, newID(), "inbox")) // so the key outlives its group grant
	expect(t, 204, e.grantKey(partner.key, box, viewer, "reader"))
	mine := newReader()
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+mine, partner.key, nil))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+newReader(), vendor.key, nil))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+newReader(), viewer, nil))
	expect(t, 201, e.send(partner.key, box, []byte{1}))

	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+box+"/grants/accounts/"+vendor.id, partner.key, nil))
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+box+"/grants/keys/"+hashOf(viewer), partner.key, nil))
	if n := e.readerCount(box); n != 1 {
		t.Fatalf("%d readers after revoking two members, want 1", n)
	}
	expect(t, 204, e.do("POST", "/v2/mailboxes/"+box+"/ack", partner.key, `{"reader":"`+mine+`","upTo":1}`))
	if e.count("messages") != 0 {
		t.Fatal("a message still waits for a revoked member")
	}
}

// A reader is acknowledged only by its own device, and removed by its device or an owner: another member
// can't make messages vanish before a device has them.
func TestOnlyItsDeviceAcksAReader(t *testing.T) {
	e := newEnv(t, 0)
	partner, coordinator := e.newAccount("JaneDoe88"), e.newAccount("DayOfCoord")
	box := newID()
	expect(t, 201, e.mailbox(partner.key, box, "group"))
	expect(t, 204, e.grantAccount(partner.key, box, coordinator, "writer"))
	viewer := newKey()
	expect(t, 204, e.grantKey(partner.key, box, viewer, "reader"))
	theirs := newReader()
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+box+"/readers/"+theirs, viewer, nil))
	expect(t, 201, e.send(partner.key, box, []byte{1}))

	expect(t, 404, e.do("POST", "/v2/mailboxes/"+box+"/ack", coordinator.key, `{"reader":"`+theirs+`","upTo":1}`))
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+box+"/readers/"+theirs, coordinator.key, nil))
	if e.readerCount(box) != 1 || e.count("messages") != 1 {
		t.Fatal("a writer acknowledged or removed another device's reader")
	}
	expect(t, 204, e.do("POST", "/v2/mailboxes/"+box+"/ack", viewer, `{"reader":"`+theirs+`","upTo":1}`))
	if e.count("messages") != 0 {
		t.Fatal("the device's own ack didn't count")
	}
	// An owner may remove any reader, e.g. one it registered for a device that is gone.
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+box+"/readers/"+theirs, partner.key, nil))
	if e.readerCount(box) != 0 {
		t.Fatal("an owner couldn't remove a reader")
	}
}

// The limits by IP address and username can be set from the environment (docs/cloud-api.md, Limits).
func TestLimitsFromEnvironment(t *testing.T) {
	t.Setenv("ROCKGEL_ACCOUNTS_PER_IP_HOUR", "7")
	t.Setenv("ROCKGEL_SIGN_INS_PER_IP_MINUTE", "30")
	t.Setenv("ROCKGEL_FAILED_SIGN_INS_PER_HOUR", "12")
	cfg := ConfigFromEnv()
	if cfg.AccountsPerIPHour != 7 || cfg.SignInsPerIPMinute != 30 || cfg.FailedSignInsPerHour != 12 {
		t.Fatalf("limits not read: %+v", cfg)
	}
	t.Setenv("ROCKGEL_ACCOUNTS_PER_IP_HOUR", "")
	if ConfigFromEnv().AccountsPerIPHour != AccountsPerIPHour {
		t.Fatal("an unset limit isn't the default")
	}
}
