// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests that nobody can use up the server's storage (storage.go) or memory (memory.go): not someone with no
// account, and not one account at the others' expense.

// openRequest sends a request's head and the start of its body on a connection of its own, and leaves it open.
func (e *testEnv) openRequest(method, path, key string, claim int, start []byte) net.Conn {
	e.t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(e.url, "http://"))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", method, path, key, claim)
	if _, err := conn.Write(start); err != nil {
		e.t.Fatal(err)
	}
	return conn
}

func (e *testEnv) memoryHeld() (used int64, waiting int) {
	b := e.srv.memory
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used, len(b.waiting)
}

// eventually waits up to 5 seconds for ok.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never happened: " + what)
		}
	}
}

func (e *testEnv) ackAll(key, mailbox, reader string) {
	e.t.Helper()
	expect(e.t, 204, e.do("POST", "/v2/mailboxes/"+mailbox+"/ack", key, fmt.Sprintf(`{"reader":%q,"upTo":1000000}`, reader)))
}

// However many keys someone with no account makes, viewers' inboxes together get a tenth of the storage. Teams
// and sign-ups keep the rest.
func TestStrangersCantFillTheServer(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, MaxStorageMB: 40})
	tm := e.newTeam()
	stored := 0
	for size := MaxInboxBytes; size > 0; {
		key, inbox := newKey(), newID()
		expect(t, 201, e.mailbox(key, inbox, "inbox"))
		switch r := e.send(key, inbox, make([]byte, size)); r.status {
		case 201:
			stored += size
		case 507:
			size /= 2
		default:
			t.Fatalf("status %d: %s", r.status, r.body)
		}
	}
	if most := 4 << 20; stored > most || stored < most*3/4 {
		t.Fatalf("strangers stored %d bytes, want nearly %d", stored, most)
	}
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 0, make([]byte, 30<<20)))
	expect(t, 201, e.send(tm.partner.key, tm.group, make([]byte, 1<<20)))
	e.newAccount("NewCouple")
	// And after the totals are measured again.
	e.clock.Advance(storageRemeasure)
	expect(t, 201, e.send(tm.partner.key, tm.group, make([]byte, 1<<20)))
	key, inbox := newKey(), newID()
	expect(t, 201, e.mailbox(key, inbox, "inbox"))
	expect(t, 507, e.send(key, inbox, make([]byte, 1000)))
}

// A personal inbox gets only new group secrets, so it holds 1 MiB, and room comes back as they are fetched. A
// viewer's device has one inbox, as an account does.
func TestInboxHoldsOneMiB(t *testing.T) {
	e := newEnv(t, 0)
	viewer, inbox, reader := newKey(), newID(), newReader()
	expect(t, 201, e.mailbox(viewer, inbox, "inbox"))
	expect(t, 409, e.mailbox(viewer, newID(), "inbox"))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+inbox+"/readers/"+reader, viewer, nil))
	expect(t, 413, e.send(viewer, inbox, make([]byte, MaxInboxBytes+1)))
	expect(t, 201, e.send(viewer, inbox, make([]byte, MaxInboxBytes)))
	expect(t, 507, e.send(viewer, inbox, []byte("rekey")))
	e.ackAll(viewer, inbox, reader)
	expect(t, 201, e.send(viewer, inbox, []byte("rekey")))
	// An account's inbox is the same.
	jane, hers := e.newAccount("JaneDoe88"), newID()
	expect(t, 201, e.mailbox(jane.key, hers, "inbox"))
	expect(t, 201, e.send(jane.key, hers, make([]byte, 600<<10)))
	expect(t, 507, e.send(jane.key, hers, make([]byte, 600<<10)))
}

// Viewers' new inboxes are limited by IP address. Trying again, and the ones accounts make, don't count.
func TestViewerInboxesPerIP(t *testing.T) {
	e := newEnvWith(t, 0, Config{InboxesPerIPHour: 3})
	first, inbox := newKey(), newID()
	expect(t, 201, e.mailbox(first, inbox, "inbox"))
	for i := 0; i < 5; i++ {
		expect(t, 200, e.mailbox(first, inbox, "inbox"))
		expect(t, 409, e.mailbox(newKey(), inbox, "inbox"))
	}
	expect(t, 201, e.mailbox(newKey(), newID(), "inbox"))
	expect(t, 201, e.mailbox(newKey(), newID(), "inbox"))
	late := newKey()
	expect(t, 429, e.mailbox(late, newID(), "inbox"))
	expect(t, 401, e.do("GET", "/v2/mailboxes/"+inbox+"/messages", late, nil)) // its key wasn't kept
	expect(t, 201, e.mailbox(e.newAccount("JaneDoe88").key, newID(), "inbox"))
	e.clock.Advance(time.Hour)
	expect(t, 201, e.mailbox(late, newID(), "inbox"))
}

// One IPv6 network counts as one address, or its owner could take a new address for every request. The sign-in
// history still shows the address itself.
func TestIPv6NetworkCountsAsOneAddress(t *testing.T) {
	e := newEnvWith(t, 0, Config{InboxesPerIPHour: 2, ClientIPHeader: "X-Real-IP"})
	from := func(ip string) resp {
		return e.do("PUT", "/v2/mailboxes/"+newID(), newKey(), `{"kind":"inbox"}`, "X-Real-IP", ip)
	}
	expect(t, 201, from("2001:db8:1:2::1"))
	expect(t, 201, from("2001:db8:1:2:ffff::9"))
	expect(t, 429, from("2001:db8:1:2:3::"))
	expect(t, 201, from("2001:db8:1:3::1"))
	for i := 0; i < 2; i++ {
		expect(t, 201, from("203.0.113.7"))
		expect(t, 201, from("203.0.113.8"))
	}
	expect(t, 429, from("203.0.113.7"))

	jane := e.newAccount("JaneDoe88")
	r := e.do("POST", "/v2/sessions", "", signInBody(jane.username, jane.loginKey, newKey()), "X-Real-IP", "2001:db8:1:2::1")
	expect(t, 201, r)
	if r = e.do("GET", "/v2/account", jane.key, nil); !strings.Contains(string(r.body), `"2001:db8:1:2::1"`) {
		t.Fatalf("the sign-in history lacks the address: %s", r.body)
	}
}

// One account can store only so much, in all its mailboxes together, and others aren't affected. Its data
// counts toward the account that made the mailbox: granting someone a full mailbox doesn't use up their room.
func TestStoragePerAccount(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, MaxAccountMB: 2})
	greedy, other := e.newAccount("Greedy"), e.newAccount("JaneDoe88")
	a, b, theirs := newID(), newID(), newID()
	expect(t, 201, e.mailbox(greedy.key, a, "group"))
	expect(t, 201, e.mailbox(greedy.key, b, "group"))
	expect(t, 201, e.mailbox(other.key, theirs, "group"))
	expect(t, 200, e.putCloud(greedy.key, a, 0, make([]byte, 1<<20)))
	expect(t, 201, e.send(greedy.key, b, make([]byte, 900<<10)))
	expect(t, 507, e.send(greedy.key, a, make([]byte, 200<<10)))
	expect(t, 507, e.putCloud(greedy.key, b, 0, make([]byte, 200<<10)))
	tablet, _ := e.signIn(greedy)
	expect(t, 507, e.send(tablet, b, make([]byte, 200<<10)))

	expect(t, 204, e.grantAccount(greedy.key, a, other, "owner"))
	expect(t, 204, e.grantAccount(greedy.key, b, other, "owner"))
	expect(t, 507, e.send(other.key, a, make([]byte, 200<<10))) // still greedy's room
	expect(t, 201, e.send(other.key, theirs, make([]byte, 1500<<10)))

	// Room that is freed can be used again within seconds, not at the next minute.
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+b, greedy.key, nil))
	e.clock.Advance(accountRemeasure)
	expect(t, 201, e.send(greedy.key, a, make([]byte, 200<<10)))

	// With its maker's account gone, a mailbox has a limit of its own, and still isn't the other owner's.
	expect(t, 204, e.do("DELETE", "/v2/account", greedy.key, `{"currentLoginKey":"`+greedy.loginKey+`"}`))
	expect(t, 201, e.send(other.key, a, make([]byte, 700<<10)))
	expect(t, 507, e.send(other.key, a, make([]byte, 700<<10)))
	expect(t, 201, e.send(other.key, theirs, make([]byte, 300<<10)))
}

// A team cloud updated again and again takes the room of one copy, not of every update.
func TestReplacedCloudCopiesDontAddUp(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, MaxAccountMB: 2})
	jane, group := e.newAccount("JaneDoe88"), newID()
	expect(t, 201, e.mailbox(jane.key, group, "group"))
	for version := 0; version < 6; version++ {
		expect(t, 200, e.putCloud(jane.key, group, version, make([]byte, 900<<10)))
	}
}

// Backups moved to a mailbox another account made count toward that account, so moving can't get round the
// limit. Nothing is lost when it refuses.
func TestMovedBackupsNeedRoom(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, MaxAccountMB: 2})
	a, b := e.newAccount("PartnerA"), e.newAccount("PartnerB")
	old, next := newID(), newID()
	expect(t, 201, e.mailbox(a.key, old, "group"))
	expect(t, 204, e.grantAccount(a.key, old, b, "owner"))
	expect(t, 200, e.putCloud(a.key, old, 0, make([]byte, 1<<20)))
	e.clock.Advance(24 * time.Hour)
	expect(t, 201, e.mailbox(b.key, next, "group"))
	expect(t, 201, e.send(b.key, next, make([]byte, 1200<<10)))
	move := func() resp {
		return e.do("POST", "/v2/mailboxes/"+next+"/cloud/move", b.key, fmt.Sprintf(`{"from":%q}`, old))
	}
	expect(t, 507, move())
	expect(t, 200, e.getCloud(b.key, old))
	reader := newReader()
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+next+"/readers/"+reader, b.key, nil))
	e.ackAll(b.key, next, reader)
	e.clock.Advance(accountRemeasure)
	expect(t, 204, move())
	if days := e.cloudBackupDays(b.key, next); len(days) != 1 {
		t.Fatalf("backups %v, want one", days)
	}
	expect(t, 507, e.send(b.key, next, make([]byte, 1200<<10))) // they count now
}

// Saying a body is large and hanging up sets no room aside once the connection is gone.
func TestAbandonedUploadsGiveTheirRoomBack(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, MaxStorageMB: 100})
	tm := e.newTeam()
	for i := 0; i < 40; i++ { // 160 MiB in all
		conn := e.openRequest("POST", "/v2/mailboxes/"+tm.group+"/messages", tm.partner.key, MaxMessageBytes, nil)
		eventually(t, "the upload starts", func() bool { used, _ := e.memoryHeld(); return used > 0 })
		conn.Close()
		eventually(t, "the upload ends", func() bool { used, _ := e.memoryHeld(); return used == 0 })
	}
	for i := 0; i < 5; i++ { // and for the team cloud, 160 MiB in all
		conn := e.openRequest("PUT", "/v2/mailboxes/"+tm.group+"/cloud", tm.partner.key+"\r\nRockgel-Cloud-Base: 0\r\nRockgel-Cloud-Epoch: 1",
			MaxCloudBytes, []byte("x"))
		eventually(t, "the update starts", func() bool { return len(e.srv.transfers) > 0 })
		conn.Close()
		eventually(t, "the update ends", func() bool { return len(e.srv.transfers) == 0 })
	}
	expect(t, 200, e.putCloud(tm.partner.key, tm.group, 0, make([]byte, 20<<20)))
	if e.count("messages") != 0 {
		t.Fatal("a message was stored")
	}
}

// Rows that hold no data, which the storage totals don't count, are limited by number.
func TestRowLimits(t *testing.T) {
	e := newEnv(t, 0)
	viewer, inbox := newKey(), newID()
	expect(t, 201, e.mailbox(viewer, inbox, "inbox"))
	last := newReader()
	for i := 0; i < MaxReadersPerDevice-1; i++ {
		expect(t, 200, e.do("PUT", "/v2/mailboxes/"+inbox+"/readers/"+newReader(), viewer, nil))
	}
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+inbox+"/readers/"+last, viewer, nil))
	expect(t, 409, e.do("PUT", "/v2/mailboxes/"+inbox+"/readers/"+newReader(), viewer, nil))
	expect(t, 200, e.do("PUT", "/v2/mailboxes/"+inbox+"/readers/"+last, viewer, nil)) // a retry
	if n := e.readerCount(inbox); n != MaxReadersPerDevice {
		t.Fatalf("%d readers, want %d", n, MaxReadersPerDevice)
	}
	for i := 0; i < MaxInboxGrants-1; i++ { // the owner has one
		expect(t, 204, e.grantKey(viewer, inbox, newKey(), "sender"))
	}
	expect(t, 409, e.grantKey(viewer, inbox, newKey(), "sender"))

	jane := e.newAccount("JaneDoe88")
	var boxes []string
	for i := 0; i < MaxMailboxes; i++ {
		boxes = append(boxes, newID())
		expect(t, 201, e.mailbox(jane.key, boxes[i], "vendor"))
	}
	expect(t, 409, e.mailbox(jane.key, newID(), "vendor"))
	expect(t, 200, e.mailbox(jane.key, boxes[0], "vendor")) // a retry
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+boxes[0], jane.key, nil))
	expect(t, 201, e.mailbox(jane.key, newID(), "vendor"))

	for i := 0; i < MaxInvites; i++ {
		expect(t, 201, e.do("POST", "/v2/invites", jane.key, `{"token":"`+newKey()+`"}`))
	}
	expect(t, 409, e.do("POST", "/v2/invites", jane.key, `{"token":"`+newKey()+`"}`))
	expect(t, 201, e.do("POST", "/v2/invites", e.newAccount("Other").key, `{"token":"`+newKey()+`"}`))
}

// Many slow uploads and downloads of the largest messages at once hold no more memory than the budget, one
// team can't take all of it, and it all comes back when the connections close.
func TestLargeMessagesShareTheMemoryBudget(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, BodyMemoryMB: 24})
	busy, jane := e.newAccount("Busy"), e.newAccount("JaneDoe88")
	box, group := newID(), newID()
	expect(t, 201, e.mailbox(busy.key, box, "group"))
	expect(t, 201, e.mailbox(jane.key, group, "group"))
	small := newID()
	expect(t, 201, e.mailbox(busy.key, small, "group"))
	expect(t, 201, e.send(busy.key, box, make([]byte, MaxMessageBytes)))
	check := func(what string, open func() net.Conn) {
		t.Helper()
		var conns []net.Conn
		for i := 0; i < 30; i++ {
			conns = append(conns, open())
		}
		eventually(t, what+" wait their turn", func() bool { _, waiting := e.memoryHeld(); return waiting >= 20 })
		if used, _ := e.memoryHeld(); used > maxHold {
			t.Fatalf("%s: one account holds %d MiB, want at most %d", what, used>>20, maxHold>>20)
		}
		expect(t, 201, e.send(jane.key, group, make([]byte, MaxMessageBytes)))
		expect(t, 200, e.do("GET", "/v2/mailboxes/"+group+"/messages", jane.key, nil))
		expect(t, 201, e.send(busy.key, small, make([]byte, 1000))) // small ones never wait, even its own
		expect(t, 200, e.do("GET", "/v2/mailboxes/"+small+"/messages", busy.key, nil))
		for _, c := range conns {
			c.Close()
		}
		// A connection closed while its request waits is noticed once it gets its turn.
		eventually(t, what+" give their memory back", func() bool { used, waiting := e.memoryHeld(); return used == 0 && waiting == 0 })
	}
	check("uploads", func() net.Conn {
		return e.openRequest("POST", "/v2/mailboxes/"+box+"/messages", busy.key, MaxMessageBytes, make([]byte, 100))
	})
	check("downloads", func() net.Conn {
		return e.openRequest("GET", "/v2/mailboxes/"+box+"/messages", busy.key, 0, nil)
	})
	if len(e.srv.memory.callers) != 0 {
		t.Fatalf("%d callers left", len(e.srv.memory.callers))
	}
}

// The body of a join request, an approval or a keyring is read only for an invite or a key that exists.
func TestLargeBodiesAreCheckedFirst(t *testing.T) {
	e := newEnv(t, 0)
	jane, token := e.newAccount("JaneDoe88"), newKey()
	expect(t, 201, e.do("POST", "/v2/invites", jane.key, `{"token":"`+token+`"}`))
	for _, c := range []struct {
		method, path, key string
		want              int
	}{
		{"POST", "/v2/invites/" + newKey() + "/request", "", 410},
		{"POST", "/v2/invites/" + newKey() + "/approve", jane.key, 410},
		{"POST", "/v2/invites/" + token + "/approve", e.newAccount("Other").key, 403},
		{"PUT", "/v2/account/keyring", newKey(), 401},
	} {
		// More than net/http waits for before it answers, and none of it is sent.
		conn := e.openRequest(c.method, c.path, c.key, 300<<10, nil)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.path, err)
		}
		conn.Close()
		if res.StatusCode != c.want {
			t.Fatalf("%s %s: status %d, want %d", c.method, c.path, res.StatusCode, c.want)
		}
	}
}

func TestMemoryBudget(t *testing.T) {
	const mib = 1 << 20
	ctx := context.Background()
	account := func(n int) payer { return payer{account: []byte{byte(n)}} }
	guest := func(n int) payer { return payer{ip: fmt.Sprint(n)} }
	get := func(b *memoryBudget, by payer, size int64) func() {
		t.Helper()
		release, err := b.acquire(ctx, by, size, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	refused := func(b *memoryBudget, by payer, size int64) {
		t.Helper()
		_, err := b.acquire(ctx, by, size, 20*time.Millisecond)
		var ae *apiError
		if !errors.As(err, &ae) || ae.status != 503 {
			t.Fatalf("%v, want 503", err)
		}
	}

	// One account gets 8 MiB, all together 24.
	b := newMemoryBudget(24 * mib)
	done := get(b, account(1), 5*mib)
	refused(b, account(1), 4*mib)
	get(b, account(1), 3*mib)
	get(b, account(2), 8*mib)
	get(b, account(3), 8*mib)
	refused(b, account(4), 1)
	done()
	get(b, account(4), 5*mib)

	// One address with no account gets 2 MiB, and all of them together a third.
	b = newMemoryBudget(24 * mib)
	for i := 0; i < 4; i++ {
		get(b, guest(i), 2*mib)
		refused(b, guest(i), 1)
	}
	refused(b, guest(9), 1)
	get(b, account(1), 8*mib)
	get(b, account(2), 8*mib)

	// A large body that waits isn't overtaken by small ones that would fit.
	b = newMemoryBudget(16 * mib)
	first := get(b, account(1), 8*mib)
	get(b, account(2), 4*mib)
	large := make(chan func())
	go func() { large <- get(b, account(3), 8*mib) }()
	waiting := func(n int) func() bool {
		return func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.waiting) == n }
	}
	eventually(t, "the large one waits", waiting(1))
	refused(b, account(4), mib)
	first()
	(<-large)()

	// A client that goes away stops waiting, and what it left behind doesn't hold anyone up.
	b = newMemoryBudget(16 * mib)
	get(b, account(1), 8*mib)
	gone, cancel := context.WithCancel(ctx)
	ended := make(chan error)
	go func() {
		_, err := b.acquire(gone, account(1), mib, time.Minute)
		ended <- err
	}()
	eventually(t, "it waits", waiting(1))
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	get(b, account(2), 8*mib)
	if !waiting(0)() || b.used != 16*mib {
		t.Fatalf("%d waiting, %d bytes held", len(b.waiting), b.used)
	}
}

// Sign-ups sent at the same moment can't pass the limit per IP address together, and one that fails gives its
// place back.
func TestParallelSignUpsStayInTheLimit(t *testing.T) {
	e := newEnvWith(t, 0, Config{AccountsPerIPHour: 5})
	e.newAccount("First")
	taken := &testAccount{username: "first", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
	for i := 0; i < 8; i++ {
		expect(t, 409, e.do("POST", "/v2/accounts", "", e.createAccountBody(taken)))
	}
	var wg sync.WaitGroup
	statuses := make(chan int, 20)
	for i := 0; i < 20; i++ {
		body := e.createAccountBody(&testAccount{username: fmt.Sprintf("bulk_%d", i), loginKey: newKey(),
			recoveryKey: newKey(), key: newKey(), device: newReader()})
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- e.do("POST", "/v2/accounts", "", body).status
		}()
	}
	wg.Wait()
	close(statuses)
	made := 0
	for s := range statuses {
		if s == 201 {
			made++
		} else if s != 429 {
			t.Fatalf("status %d, want 201 or 429", s)
		}
	}
	if made != 4 {
		t.Fatalf("%d accounts made, want 4", made)
	}
}

// A sign-in with a name no account can have is refused like any other, and leaves nothing in memory.
func TestImpossibleUsernamesArentRemembered(t *testing.T) {
	e := newEnv(t, 0)
	for _, name := range []string{strings.Repeat("a", 15_000), "ab", "", "jane doe"} {
		for path, headers := range map[string][]string{"/v2/sessions": nil, "/account/session": {portalHeader, "1"}} {
			expect(t, 401, e.do("POST", path, "", fmt.Sprintf(`{"username":%q,"loginKey":%q,"device":%s}`,
				name, newKey(), deviceJSON(newReader(), newKey(), "x")), headers...))
		}
	}
	if n := len(e.srv.passwordFails.counts) + len(e.srv.usernameFails.counts); n != 0 {
		t.Fatalf("%d usernames kept", n)
	}
}

// Viewers' inboxes are limited even on a server with no storage limit of its own.
func TestGuestLimit(t *testing.T) {
	for total, want := range map[int64]int64{0: 1 << 30, 1000 << 20: 100 << 20} {
		if got := guestLimit(total); got != want {
			t.Fatalf("guestLimit(%d) = %d, want %d", total, got, want)
		}
	}
}

// Mailboxes made before the server recorded who made them count toward one of their owners; a viewer's inbox
// toward nobody.
func TestMailboxCreatorIsFilledIn(t *testing.T) {
	ctx := context.Background()
	tx, err := testPool(t).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) // the whole test runs in a schema that is never committed
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	run("CREATE SCHEMA before_v8")
	run("SET LOCAL search_path TO before_v8")
	migrate := func(from, to int) {
		t.Helper()
		for _, m := range migrations {
			if m.version >= from && m.version <= to {
				sql, err := migrationFS.ReadFile("migrations/" + m.file)
				if err != nil {
					t.Fatal(err)
				}
				run(string(sql))
			}
		}
	}
	migrate(1, 7)
	id := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	account := func(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }
	for _, b := range []byte{1, 2} {
		run(`INSERT INTO accounts (id, username, username_lower, login_hash, recovery_hash, wrapped_password, wrapped_recovery,
				keyring, keyring_version, created_on, last_used_on)
			VALUES ($1, $2, $2, $3, $3, 'x', 'x', 'x', 1, '2027-01-01', '2027-01-01')`, account(b), fmt.Sprintf("user%d", b), id(b))
	}
	for b, kind := range map[byte]string{10: "group", 11: "inbox"} {
		run("INSERT INTO mailboxes (id, kind, created_at, last_used_on) VALUES ($1, $2, '2027-01-01', '2027-01-01')", id(b), kind)
	}
	run("INSERT INTO access_keys (key_hash, kind, last_used_on) VALUES ($1, 'key', '2027-01-01')", id(20))
	run("INSERT INTO mailbox_grants (mailbox_id, account_id, role) VALUES ($1, $2, 'writer'), ($1, $3, 'owner')", id(10), account(1), account(2))
	run("INSERT INTO mailbox_grants (mailbox_id, key_hash, role) VALUES ($1, $2, 'owner')", id(11), id(20))
	migrate(8, 8)
	for b, want := range map[byte][]byte{10: account(2), 11: nil} {
		var got []byte
		if err := tx.QueryRow(ctx, "SELECT created_by FROM mailboxes WHERE id = $1", id(b)).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("mailbox %d counts toward %x, want %x", b, got, want)
		}
	}
}
