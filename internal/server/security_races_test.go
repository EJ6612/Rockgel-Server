// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Tests that sending requests at the same moment gets nobody past a rule that holds for one at a time.

// together sends n requests at once and returns how many got each status.
func together(n int, send func(i int) resp) map[int]int {
	var wg sync.WaitGroup
	statuses := make([]int, n)
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			statuses[i] = send(i).status
		}()
	}
	close(start)
	wg.Wait()
	got := map[int]int{}
	for _, s := range statuses {
		got[s]++
	}
	return got
}

// heldBack runs both at once, but keeps either from finishing until each has made its checks or waits for the
// other. Both delete the keys that open nothing any more as one of their last steps, so a lock on such a key stops
// them there.
func (e *testEnv) heldBack(a, b func() resp) (first, second resp) {
	e.t.Helper()
	ctx := e.t.Context()
	key := randomBytes(32)
	if _, err := e.pool.Exec(ctx, "INSERT INTO access_keys (key_hash, kind, last_used_on) VALUES ($1, 'key', $2)", key, e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT 1 FROM access_keys WHERE key_hash = $1 FOR UPDATE", key); err != nil {
		e.t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); first = a() }()
	go func() { defer wg.Done(); second = b() }()
	eventually(e.t, "both requests wait", func() bool {
		return e.count("pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'") == 2
	})
	if err := tx.Rollback(ctx); err != nil {
		e.t.Fatal(err)
	}
	wg.Wait()
	return first, second
}

// Two partners who remove each other, or step down, at the same moment can't leave the team with nobody to manage
// it: a mailbox keeps at least one owner. With none, nobody could remove a member or delete the team's data.
func TestPartnersLeavingTogetherLeaveAnOwner(t *testing.T) {
	for what, change := range map[string]func(e *testEnv, group string, by, whose *testAccount) resp{
		"remove each other": func(e *testEnv, group string, by, whose *testAccount) resp {
			return e.do("DELETE", "/v2/mailboxes/"+group+"/grants/accounts/"+whose.id, by.key, nil)
		},
		"both leave": func(e *testEnv, group string, by, _ *testAccount) resp {
			return e.do("DELETE", "/v2/mailboxes/"+group+"/grants/accounts/"+by.id, by.key, nil)
		},
	} {
		e := newEnv(t, 0)
		jane, sam, group := e.newAccount("JaneDoe88"), e.newAccount("SamR"), newID()
		expect(t, 201, e.mailbox(jane.key, group, "group"))
		expect(t, 204, e.grantAccount(jane.key, group, sam, "owner"))
		a, b := e.heldBack(func() resp { return change(e, group, jane, sam) }, func() resp { return change(e, group, sam, jane) })
		if n := e.count("mailbox_grants WHERE role = 'owner'"); n != 1 {
			t.Errorf("when two partners %s, the group has %d owners left (answers %d and %d)", what, n, a.status, b.status)
		}
	}
}

// Demoting each other is the same, without the step heldBack relies on, so it is tried many times.
func TestPartnersDemotingEachOtherLeaveAnOwner(t *testing.T) {
	e := newEnv(t, 0)
	jane, sam := e.newAccount("JaneDoe88"), e.newAccount("SamR")
	people := []*testAccount{jane, sam}
	left := 0
	for range 50 {
		group := newID()
		expect(t, 201, e.mailbox(jane.key, group, "group"))
		expect(t, 204, e.grantAccount(jane.key, group, sam, "owner"))
		together(2, func(i int) resp { return e.grantAccount(people[i].key, group, people[1-i], "reader") })
		if e.count("mailbox_grants WHERE role = 'owner'") == 0 {
			left++
		}
		if _, err := e.pool.Exec(t.Context(), "DELETE FROM mailboxes"); err != nil {
			t.Fatal(err)
		}
	}
	if left > 0 {
		t.Errorf("%d of 50 groups were left without an owner", left)
	}
}

// Two partners who delete their accounts at the same moment take the team's data with them, as the second does when
// they go one after the other (R12.7b).
func TestPartnersDeletingTogetherDeleteTheTeam(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	sam := e.newAccount("SamR")
	expect(t, 204, e.grantAccount(tm.partner.key, tm.group, sam, "owner"))
	expect(t, 200, e.putCloud(sam.key, tm.group, 0, []byte("the plan")))
	expect(t, 201, e.send(sam.key, tm.group, []byte("a message")))
	remove := func(a *testAccount) func() resp {
		return func() resp { return e.do("DELETE", "/v2/account", a.key, proofBody(a)) }
	}
	a, b := e.heldBack(remove(tm.partner), remove(sam))
	expect(t, 204, a)
	expect(t, 204, b)
	if e.count("mailboxes") != 0 || e.count("messages") != 0 || e.count("team_clouds") != 0 || e.count("pg_largeobject_metadata") != 0 {
		t.Errorf("both partners are gone, but %d mailboxes, %d messages and %d team clouds remain", e.count("mailboxes"), e.count("messages"), e.count("team_clouds"))
	}
}

// What works once works once.
func TestOneUseInParallel(t *testing.T) {
	const n = 12
	e := newEnv(t, 0)
	w := e.newWorld()
	p := w.partner
	want := func(what string, got, want map[int]int) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	// Different people asking to join with one invite: one is let in.
	want("join requests", together(n, func(i int) resp {
		return e.do("POST", "/v2/invites/"+w.openInvite+"/request", "", fmt.Appendf(nil, "person %d", i))
	}), map[int]int{202: 1, 410: n - 1})
	want("approvals of an invite", together(n, func(i int) resp {
		return e.do("POST", "/v2/invites/"+w.openInvite+"/approve", p.key, fmt.Appendf(nil, "welcome %d", i))
	}), map[int]int{204: 1, 409: n - 1})
	want("confirmations", together(n, func(int) resp { return e.do("DELETE", "/v2/invites/"+w.openInvite+"/response", "", nil) }),
		map[int]int{204: 1, 410: n - 1})
	token := newID()
	want("invites with one token", together(n, func(int) resp { return e.do("POST", "/v2/invites", p.key, `{"token":"`+token+`"}`) }),
		map[int]int{201: 1, 409: n - 1})

	// One yes signs in one device, or one browser.
	devices, sessions := e.count("access_keys"), e.count("portal_sessions")
	for _, a := range e.do("GET", "/v2/account/approvals", p.key, nil).json(t)["approvals"].([]any) {
		expect(t, 204, e.do("POST", "/v2/account/approvals/"+a.(map[string]any)["id"].(string), p.key, `{"approve":true}`))
	}
	want("an approved device", together(n, func(int) resp { return e.do("GET", "/v2/sessions/"+w.approval, "", nil) }), map[int]int{201: 1, 410: n - 1})
	want("an approved browser", together(n, func(int) resp { return e.do("GET", "/account/session/"+w.portalApproval, "", nil) }), map[int]int{201: 1, 410: n - 1})
	if e.count("access_keys") != devices+1 || e.count("portal_sessions") != sessions+1 {
		t.Error("an approval signed in more than one")
	}

	// One proof of work makes one account, and a name belongs to one.
	bodies := make([]string, n)
	bodies[0] = e.createAccountBody(&testAccount{username: "One", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()})
	want("one proof of work", together(n, func(int) resp { return e.do("POST", "/v2/accounts", "", bodies[0]) }), map[int]int{201: 1, 403: n - 1})
	for i := range bodies {
		name := []string{"Popular", "POPULAR", "popular"}[i%3]
		bodies[i] = e.createAccountBody(&testAccount{username: name, loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()})
	}
	want("one username", together(n, func(i int) resp { return e.do("POST", "/v2/accounts", "", bodies[i]) }), map[int]int{201: 1, 409: n - 1})

	// Changes from one version: one wins, and the rest learn of it.
	want("the keyring", together(n, func(int) resp {
		return e.do("PUT", "/v2/account/keyring", p.key, `{"keyring":"`+encode(randomBytes(40))+`","baseVersion":1}`)
	}), map[int]int{200: 1, 409: n - 1})
	want("a restore", together(4, func(int) resp {
		return e.do("POST", "/v2/mailboxes/"+w.group+"/cloud/restore", p.key, randomBytes(100),
			"Rockgel-Cloud-Base", "2", "Rockgel-Cloud-Epoch", "1", "Rockgel-Restore-From", w.backup)
	}), map[int]int{200: 1, 409: 3})
}

// The limit of 20 devices holds for sign-ins at the same moment, and one device signing in twice stays one device.
func TestDeviceLimitInParallel(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	got := together(MaxDevices+10, func(int) resp {
		return e.do("POST", "/v2/sessions", "", signInBody(a.username, a.loginKey, newKey()))
	})
	if got[201] != MaxDevices-1 || got[409] != 11 || e.count("access_keys") != MaxDevices {
		t.Errorf("%v, and %d devices", got, e.count("access_keys"))
	}
	b := e.newAccount("SamR")
	id := newReader()
	together(8, func(int) resp {
		return e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"loginKey":%q,"device":%s}`, b.username, b.loginKey, deviceJSON(id, newKey(), "Same")))
	})
	if n := len(e.do("GET", "/v2/account", b.key, nil).json(t)["devices"].([]any)); n != 2 {
		t.Errorf("one more device is listed as %d", n-1)
	}
}

// A device signing out, an account or a mailbox being deleted, and everything else sent at that moment: each request
// is either in time or refused as it would be a moment later, never with an internal error, and what was ended leaves
// nothing behind.
func TestEndingThingsDuringOtherRequests(t *testing.T) {
	e := newEnv(t, 0)
	partner, coord := e.newAccount("JaneDoe88"), e.newAccount("Coord")
	atOnce := func(what string, allowed []int, requests ...func() resp) {
		t.Helper()
		answers := make([]resp, len(requests))
		together(len(requests), func(i int) resp { answers[i] = requests[i](); return answers[i] })
		for i, r := range answers {
			if !slices.Contains(allowed, r.status) {
				t.Errorf("%s, request %d: %d %s", what, i, r.status, r.body)
			}
		}
	}
	for i := range 25 {
		if i%5 == 0 {
			e.clock.Advance(25 * time.Hour) // the first request of a day also marks what it uses
		}
		group := newID()
		box := "/v2/mailboxes/" + group
		expect(t, 201, e.mailbox(partner.key, group, "group"))
		expect(t, 204, e.grantAccount(partner.key, group, coord, "writer"))

		// The tablet signs out. Only its own requests may be told 401: an app that gets one takes itself for signed out.
		tablet, tabletID := e.signIn(coord)
		var forIt resp
		atOnce("signing out", []int{200, 201, 204, 401, 409},
			func() resp { return e.do("DELETE", "/v2/sessions/self", tablet, nil) },
			func() resp { return e.do("PUT", box+"/readers/"+newReader(), tablet, nil) },
			func() resp { return e.do("POST", "/v2/invites", tablet, `{"token":"`+newID()+`"}`) },
			func() resp { return e.do("PUT", "/v2/account/devices/self", tablet, `{"name":"Late"}`) },
			func() resp {
				forIt = e.do("PUT", box+"/readers/"+newReader(), partner.key, fmt.Sprintf(`{"accountId":%q,"deviceId":%q}`, coord.id, tabletID))
				return forIt
			})
		if forIt.status == 401 {
			t.Error("a partner is told 401 because the coordinator's tablet signed out")
		}
		expect(t, 401, e.do("GET", "/v2/account", tablet, nil))
		if e.count("mailbox_readers") != 0 || e.count("invites") != 0 || e.count("access_keys WHERE device_name = 'Late'") != 0 {
			t.Fatalf("a signed-out device left %d readers and %d invites", e.count("mailbox_readers"), e.count("invites"))
		}

		// An account is deleted.
		sam := e.newAccount(fmt.Sprintf("Sam_%d", i))
		expect(t, 204, e.grantAccount(partner.key, group, sam, "writer"))
		var toIt resp
		atOnce("deleting an account", []int{200, 201, 204, 401, 403, 404},
			func() resp { return e.do("DELETE", "/v2/account", sam.key, proofBody(sam)) },
			func() resp { return e.mailbox(sam.key, newID(), "group") },
			func() resp { return e.do("POST", "/v2/invites", sam.key, `{"token":"`+newID()+`"}`) },
			func() resp { return e.do("PUT", box+"/readers/"+newReader(), sam.key, nil) },
			func() resp { return e.send(sam.key, group, []byte("x")) },
			func() resp { toIt = e.grantAccount(partner.key, group, sam, "owner"); return toIt })
		if toIt.status == 401 {
			t.Error("a partner is told 401 because another account was deleted")
		}
		if n := e.count("mailbox_grants"); n != 2 || e.count("mailboxes") != 1 || e.count("invites") != 0 || e.count("mailbox_readers") != 0 {
			t.Fatalf("a deleted account left %d grants, %d mailboxes, %d invites and %d readers", n, e.count("mailboxes"), e.count("invites"), e.count("mailbox_readers"))
		}

		// The mailbox is deleted, once by each kind of request that uses it.
		viewer := newKey()
		atOnce("deleting a mailbox", []int{200, 201, 204, 401, 403, 404},
			func() resp { return e.do("DELETE", box, partner.key, nil) },
			func() resp { return e.send(coord.key, group, []byte("x")) },
			func() resp { return e.do("PUT", box+"/readers/"+newReader(), coord.key, nil) },
			func() resp { return e.grantKey(partner.key, group, viewer, "reader") },
			func() resp { return e.grantAccount(partner.key, group, coord, "reader") },
			func() resp { return e.putCloud(partner.key, group, 0, []byte("the plan")) },
			func() resp { return e.do("GET", box+"/members", coord.key, nil) })
		for _, table := range []string{"mailboxes", "mailbox_grants", "mailbox_readers", "messages", "team_clouds", "pg_largeobject_metadata", "access_keys WHERE kind = 'key'"} {
			if n := e.count(table); n != 0 {
				t.Fatalf("a deleted mailbox left %d in %s", n, table)
			}
		}
	}
}

// Giving an account access and deleting that account lock the same two rows. Both take the account first: in opposite
// orders each could hold what the other needs, and every such meeting would take a second to sort out.
func TestGrantsAndDeletionsLockInOneOrder(t *testing.T) {
	e := newEnv(t, 0)
	ctx := t.Context()
	partner, sam, group := e.newAccount("JaneDoe88"), e.newAccount("SamR"), newID()
	expect(t, 201, e.mailbox(partner.key, group, "group"))
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockMailboxes(ctx, tx, [][]byte{mustDecode(t, group)}); err != nil {
		t.Fatal(err)
	}
	granted := make(chan resp, 1)
	go func() { granted <- e.grantAccount(partner.key, group, sam, "writer") }()
	eventually(t, "the grant waits for the mailbox", func() bool {
		return e.count("pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'") == 1
	})
	var free int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM (SELECT 1 FROM accounts WHERE username_lower = 'samr' FOR UPDATE SKIP LOCKED) a").Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free != 0 {
		t.Error("a grant waits for the mailbox before it has the account")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	expect(t, 204, <-granted)
}

// A member who is removed at the same moment as one of their devices registers leaves no reader behind: messages would
// wait for it until they expire.
func TestRemovingAMemberDuringARegistration(t *testing.T) {
	e := newEnv(t, 0)
	partner, coord, viewer := e.newAccount("JaneDoe88"), e.newAccount("Coord"), newKey()
	for i := range 50 {
		box := "/v2/mailboxes/" + newID()
		expect(t, 201, e.do("PUT", box, partner.key, `{"kind":"group"}`))
		expect(t, 204, e.do("PUT", box+"/grants/accounts/"+coord.id, partner.key, `{"role":"writer"}`))
		expect(t, 204, e.do("PUT", box+"/grants/keys/"+hashOf(viewer), partner.key, `{"role":"reader"}`))
		for _, member := range []struct{ grant, key, device string }{
			{"accounts/" + coord.id, coord.key, fmt.Sprintf(`{"accountId":%q,"deviceId":%q}`, coord.id, coord.device)},
			{"keys/" + hashOf(viewer), viewer, fmt.Sprintf(`{"keyHash":%q}`, hashOf(viewer))},
		} {
			for status := range together(3, func(i int) resp {
				switch i {
				case 0:
					return e.do("DELETE", box+"/grants/"+member.grant, partner.key, nil)
				case 1:
					return e.do("PUT", box+"/readers/"+newReader(), member.key, nil)
				}
				return e.do("PUT", box+"/readers/"+newReader(), partner.key, member.device) // a partner registers it
			}) {
				if !slices.Contains([]int{200, 204, 401, 403, 409}, status) {
					t.Errorf("try %d: %d", i, status)
				}
			}
			if n := e.count("mailbox_readers"); n != 0 {
				t.Fatalf("try %d: a removed member left %d readers", i, n)
			}
		}
		expect(t, 204, e.do("DELETE", box, partner.key, nil))
	}
}

// A transaction that another got in the way of runs again, a few times at most; one that was refused doesn't.
func TestOvertakenTransactionsRunAgain(t *testing.T) {
	e := newEnv(t, 0)
	srv, ctx := e.srv, context.Background()
	e.newAccount("JaneDoe88")
	e.newAccount("John")
	lock := func(tx pgx.Tx, username string) error {
		_, err := accountByName(ctx, tx, username)
		return err
	}
	// Each holds one account and wants the other's, so PostgreSQL has to end one of them.
	var first sync.WaitGroup
	first.Add(2)
	var runs atomic.Int32
	together(2, func(i int) resp {
		names, met := []string{"janedoe88", "john"}, false
		if err := srv.inTx(ctx, func(tx pgx.Tx) error {
			runs.Add(1)
			if err := lock(tx, names[i]); err != nil {
				return err
			}
			if !met {
				met = true
				first.Done()
				first.Wait()
			}
			return lock(tx, names[1-i])
		}); err != nil {
			t.Errorf("a transaction that was waiting for another failed: %v", err)
		}
		return resp{}
	})
	if runs.Load() != 3 {
		t.Errorf("two transactions waiting for each other took %d runs, want 3", runs.Load())
	}

	count := func(fn func(tx pgx.Tx) error, run func(context.Context, func(pgx.Tx) error) error) (int, error) {
		n := 0
		err := run(ctx, func(tx pgx.Tx) error { n++; return fn(tx) })
		return n, err
	}
	gone := func(tx pgx.Tx) error { // an invite by a key that isn't there
		_, err := tx.Exec(ctx, "INSERT INTO invites (token_hash, creator_key_hash, state, expires_at) VALUES ($1, $1, 'open', now())", randomBytes(32))
		return err
	}
	if n, err := count(gone, srv.inTx); n != maxRuns || err == nil {
		t.Errorf("a transaction that can't succeed ran %d times, want %d (%v)", n, maxRuns, err)
	}
	if n, err := count(gone, srv.inTxOnce); n != 1 || err == nil {
		t.Errorf("a transaction that can't run again ran %d times (%v)", n, err)
	}
	if n, err := count(func(pgx.Tx) error { return errUnauthorized() }, srv.inTx); n != 1 || err == nil {
		t.Errorf("a refused transaction ran %d times (%v)", n, err)
	}
}

// The limit a minute counts requests at the same moment one by one.
func TestRateLimitInParallel(t *testing.T) {
	e := newEnv(t, 20)
	a := e.newAccount("JaneDoe88")
	e.clock.Advance(time.Minute)
	if got := together(50, func(int) resp { return e.do("GET", "/v2/account", a.key, nil) }); got[200] != 20 || got[429] != 30 {
		t.Errorf("%v", got)
	}
}
