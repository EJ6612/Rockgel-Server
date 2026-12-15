// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for the server's own limits: memory, slow or cut-off clients, and requests at the same time.

// A fetch page holds about 1 MiB, so big messages come one page at a time with `more` set.
func TestFetchPagesByBytes(t *testing.T) {
	e := newEnv(t, 0)
	partner, mailbox := e.newAccount("JaneDoe88").key, newID()
	expect(t, 201, e.mailbox(partner, mailbox, "group"))
	for i := 0; i < 3; i++ {
		expect(t, 201, e.send(partner, mailbox, randomBytes(600<<10)))
	}
	for i := 0; i < 4; i++ {
		expect(t, 201, e.send(partner, mailbox, randomBytes(100)))
	}
	var pages []string
	after := 0.0
	for more := true; more; {
		r := e.do("GET", fmt.Sprintf("/v2/mailboxes/%s/messages?after=%d", mailbox, int(after)), partner, nil)
		expect(t, 200, r)
		page := r.json(t)
		msgs := page["messages"].([]any)
		pages = append(pages, fmt.Sprint(len(msgs)))
		after = msgs[len(msgs)-1].(map[string]any)["seq"].(float64)
		more = page["more"].(bool)
	}
	// 600 KiB each: one per page, until the last fits with the four small ones.
	if got := strings.Join(pages, ","); got != "1,1,5" {
		t.Fatalf("page sizes %s, want 1,1,5", got)
	}
}

// A phone with no right to send gets 401 or 403 before the server waits for, or holds, its message.
func TestSendIsCheckedBeforeTheBody(t *testing.T) {
	e := newEnv(t, 0)
	partner, viewer, mailbox := e.newAccount("JaneDoe88").key, newKey(), newID()
	expect(t, 201, e.mailbox(partner, mailbox, "group"))
	expect(t, 204, e.grantKey(partner, mailbox, viewer, roleReader))
	for _, c := range []struct {
		key  string
		want int
	}{{newKey(), 401}, {viewer, 403}} {
		body, never := io.Pipe() // announces 4 MiB and never sends a byte
		req, _ := http.NewRequest("POST", e.url+"/v2/mailboxes/"+mailbox+"/messages", body)
		req.ContentLength = MaxMessageBytes
		req.Header.Set("Authorization", "Bearer "+c.key)
		res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		never.Close()
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != c.want {
			t.Fatalf("status %d, want %d", res.StatusCode, c.want)
		}
	}
}

// Devices updating the team cloud from the same version at the same time: exactly one wins, the others get
// 409 and would merge and try again (R11.7b), and no stray data is left. Then the same on a later day, when
// each update would also back up the previous day: still one backup.
func TestParallelCloudUpdatesOneWins(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	tablet, _ := e.signIn(tm.partner)
	keys := []string{tm.partner.key, tablet, tm.coordinator.key}
	race := func(base int) {
		t.Helper()
		var wg sync.WaitGroup
		statuses := make(chan int, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				statuses <- e.putCloud(keys[i%len(keys)], tm.group, base, randomBytes(64<<10)).status
			}()
		}
		wg.Wait()
		close(statuses)
		won := 0
		for s := range statuses {
			switch s {
			case 200:
				won++
			case 409:
			default:
				t.Fatalf("update status %d", s)
			}
		}
		if won != 1 {
			t.Fatalf("%d updates from version %d won, want 1", won, base)
		}
	}
	race(0)
	if n, lo := e.count("team_clouds"), e.count("pg_largeobject_metadata"); n != 1 || lo != 1 {
		t.Fatalf("%d team clouds and %d large objects, want 1 of each", n, lo)
	}
	e.clock.Advance(24 * time.Hour)
	race(1)
	if n, lo := e.count("team_cloud_backups"), e.count("pg_largeobject_metadata"); n != 1 || lo != 2 {
		t.Fatalf("%d backups and %d large objects, want 1 and 2", n, lo)
	}
}

// A team cloud update cut off part way leaves nothing behind.
func TestCutOffUploadLeavesNothing(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	conn, err := net.Dial("tcp", strings.TrimPrefix(e.url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT /v2/mailboxes/%s/cloud HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer %s\r\n"+
		"Rockgel-Cloud-Base: 0\r\nRockgel-Cloud-Epoch: 1\r\nContent-Length: 1000000\r\n\r\n%s",
		tm.group, tm.partner.key, strings.Repeat("x", 300_000))
	time.Sleep(200 * time.Millisecond) // let the server start storing it
	conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for e.count("pg_largeobject_metadata") != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("left behind: %d large objects", e.count("pg_largeobject_metadata"))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if e.count("team_clouds") != 0 {
		t.Fatal("a team cloud was stored")
	}
}

// A message body over 4 MiB without a Content-Length (chunked) is still refused with 413 (R11.8d).
func TestChunkedMessageOverLimit(t *testing.T) {
	e := newEnv(t, 0)
	partner, mailbox := e.newAccount("JaneDoe88").key, newID()
	expect(t, 201, e.mailbox(partner, mailbox, "group"))
	req, _ := http.NewRequest("POST", e.url+"/v2/mailboxes/"+mailbox+"/messages",
		io.LimitReader(zeros{}, MaxMessageBytes+1))
	req.ContentLength = -1 // unknown: sent chunked
	req.Header.Set("Authorization", "Bearer "+partner)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 413 {
		t.Fatalf("status %d, want 413", res.StatusCode)
	}
	if e.count("messages") != 0 {
		t.Fatal("a message was stored")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// Past the storage cap, new data gets 507 while reading and deleting still work; once space is freed and
// the total is measured again, new data is accepted.
func TestStorageCap(t *testing.T) {
	e := newEnvWith(t, 0, Config{MaxBackupTransfers: 4, MaxStorageMB: 1})
	partner, mailbox, other := e.newAccount("JaneDoe88").key, newID(), newID()
	expect(t, 201, e.mailbox(partner, mailbox, "group"))
	expect(t, 201, e.mailbox(partner, other, "group"))
	expect(t, 200, e.putCloud(partner, mailbox, 0, randomBytes(600<<10)))
	expect(t, 507, e.putCloud(partner, other, 0, randomBytes(600<<10)))
	expect(t, 507, e.send(partner, mailbox, randomBytes(600<<10)))
	expect(t, 201, e.send(partner, mailbox, randomBytes(1000))) // small things still fit
	expect(t, 200, e.getCloud(partner, mailbox))
	expect(t, 204, e.do("DELETE", "/v2/mailboxes/"+mailbox, partner, nil))
	e.clock.Advance(storageRemeasure)
	expect(t, 200, e.putCloud(partner, other, 0, randomBytes(600<<10)))
}
