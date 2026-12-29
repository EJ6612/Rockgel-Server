// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests that a member can't use the server against the others: seeing vendors that aren't theirs in the portal,
// or keeping someone out of their account with wrong passwords.

// teamsPage is what the portal's teams page gets for an account.
func (e *testEnv) teamsPage(a *testAccount) string {
	e.t.Helper()
	r := e.portalDo("GET", "/account/api/teams", e.portalSignIn(a), nil)
	expect(e.t, 200, r)
	return string(r.body)
}

// A role on a group mailbox can be granted to an account without asking its owner. A vendor who makes a group of
// their own and puts a partner in it, in any role, must not learn which other vendors that partner shares with.
func TestVendorCantSeeTheOtherVendors(t *testing.T) {
	e := newEnv(t, 0)
	tm := e.newTeam()
	florist, box := e.newAccount("SecretFlorist"), newID()
	expect(t, 201, e.mailbox(tm.partner.key, box, "vendor"))
	expect(t, 204, e.grantAccount(tm.partner.key, box, florist, "reader"))
	expect(t, 201, e.send(tm.partner.key, box, make([]byte, 1234)))

	helper := e.newAccount("PhotoHelper")
	for _, role := range []string{"writer", "owner"} {
		group := newID()
		expect(t, 201, e.mailbox(tm.vendor.key, group, "group"))
		expect(t, 204, e.grantAccount(tm.vendor.key, group, tm.partner, role))
		expect(t, 204, e.grantAccount(tm.vendor.key, group, helper, "reader")) // a second account of the vendor's
	}
	for _, a := range []*testAccount{tm.vendor, helper} {
		body := e.teamsPage(a)
		if strings.Contains(body, "SecretFlorist") || strings.Contains(body, "1234") || !strings.Contains(body, `"vendors":[]`) {
			t.Errorf("%s sees %s", a.username, body)
		}
	}
	if body := e.teamsPage(tm.partner); !strings.Contains(body, `"vendors":["PhotoCo","SecretFlorist"]`) {
		t.Errorf("the partner sees %s", body)
	}
}

// Someone can coordinate two weddings. Each couple sees only its own vendors, and the coordinator sees each
// team's under that team.
func TestTeamsSharingACoordinatorDontMixVendors(t *testing.T) {
	e := newEnv(t, 0)
	coord := e.newAccount("Coord")
	team := func(partner, vendor string) *testAccount {
		p, v, group, box := e.newAccount(partner), e.newAccount(vendor), newID(), newID()
		expect(t, 201, e.mailbox(p.key, group, "group"))
		expect(t, 204, e.grantAccount(p.key, group, coord, "writer"))
		expect(t, 201, e.mailbox(p.key, box, "vendor"))
		expect(t, 204, e.grantAccount(p.key, box, coord, "owner"))
		expect(t, 204, e.grantAccount(p.key, box, v, "reader"))
		e.clock.Advance(time.Minute) // the page lists teams by age
		return p
	}
	a, b := team("PartnerA", "FloristA"), team("PartnerB", "FloristB")
	for _, c := range []struct {
		who  *testAccount
		want []string
	}{{a, []string{"FloristA"}}, {b, []string{"FloristB"}}, {coord, []string{"FloristA", "FloristB"}}} {
		var got []string
		for _, part := range strings.Split(e.teamsPage(c.who), `"vendors":`)[1:] {
			got = append(got, strings.Trim(part[:strings.Index(part, "]")], `["`))
		}
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s sees vendors %v, want %v", c.who.username, got, c.want)
		}
	}
}

const (
	home   = "203.0.113.7" // where the account's owner signed up
	hotel  = "203.0.113.8" // where the owner has never been before
	cheats = "198.51.100." // where wrong passwords come from
)

// signInFrom signs in to an account on a new device, from an address.
func (e *testEnv) signInFrom(ip, username, field, key string) int {
	return e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,%q:%q,"device":%s}`, username, field, key,
		deviceJSON(newReader(), newKey(), "x")), "X-Real-IP", ip).status
}

func newLockoutEnv(t *testing.T) (*testEnv, *testAccount) {
	e := newEnvWith(t, 0, Config{ClientIPHeader: "X-Real-IP"})
	a := &testAccount{username: "JaneDoe88", loginKey: newKey(), recoveryKey: newKey(), key: newKey(), device: newReader()}
	expect(t, 201, e.do("POST", "/v2/accounts", "", e.createAccountBody(a), "X-Real-IP", home))
	return e, a
}

// Wrong passwords block only the address they come from.
func TestWrongPasswordsDontLockTheOwnerOut(t *testing.T) {
	e, a := newLockoutEnv(t)
	for i := 0; i < FailedSignInsPerHour; i++ {
		expectStatus(t, 401, e.signInFrom(cheats+"1", "janedoe88", "loginKey", newKey()))
	}
	expectStatus(t, 429, e.signInFrom(cheats+"1", "JaneDoe88", "loginKey", newKey()))
	expectStatus(t, 429, e.signInFrom(cheats+"1", "JaneDoe88", "loginKey", a.loginKey)) // nor learns it was right
	expectStatus(t, 201, e.signInFrom(home, a.username, "loginKey", a.loginKey))
	expectStatus(t, 201, e.signInFrom(hotel, a.username, "loginKey", a.loginKey))
}

// From many addresses together, guessing stops at 100 an hour. The owner can still sign in from where they have
// before, and from anywhere with the recovery code.
func TestGuessingFromManyAddresses(t *testing.T) {
	e, a := newLockoutEnv(t)
	guesses := 0
	for ip := 1; ip <= 15; ip++ {
		for i := 0; i < FailedSignInsPerHour; i++ {
			switch status := e.signInFrom(cheats+fmt.Sprint(ip), a.username, "loginKey", newKey()); status {
			case 401:
				guesses++
			case 429:
			default:
				t.Fatalf("status %d", status)
			}
		}
	}
	if guesses != 100 {
		t.Fatalf("%d guesses checked, want 100", guesses)
	}
	expectStatus(t, 429, e.signInFrom(hotel, a.username, "loginKey", a.loginKey))
	expect(t, 429, e.do("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey),
		portalHeader, "1", "X-Real-IP", hotel))
	expectStatus(t, 201, e.signInFrom(hotel, a.username, "recoveryLoginKey", a.recoveryKey))
	expectStatus(t, 201, e.signInFrom(hotel, a.username, "loginKey", a.loginKey)) // they have been there now
	expectStatus(t, 201, e.signInFrom(home, a.username, "loginKey", a.loginKey))
	expect(t, 201, e.do("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey),
		portalHeader, "1", "X-Real-IP", home))
	// Even at home, wrong passwords stop at the limit for one address.
	for i := 0; i < FailedSignInsPerHour; i++ {
		expectStatus(t, 401, e.signInFrom(home, a.username, "loginKey", newKey()))
	}
	expectStatus(t, 429, e.signInFrom(home, a.username, "loginKey", a.loginKey))
	e.clock.Advance(time.Hour)
	expectStatus(t, 201, e.signInFrom(cheats+"200", a.username, "loginKey", a.loginKey))
}

// Wrong recovery codes are counted apart from wrong passwords, and by address too.
func TestWrongRecoveryCodes(t *testing.T) {
	e, a := newLockoutEnv(t)
	for i := 0; i < FailedSignInsPerHour; i++ {
		expectStatus(t, 401, e.signInFrom(home, a.username, "recoveryLoginKey", newKey()))
	}
	expectStatus(t, 429, e.signInFrom(home, a.username, "recoveryLoginKey", a.recoveryKey))
	expectStatus(t, 201, e.signInFrom(home, a.username, "loginKey", a.loginKey))
	expectStatus(t, 201, e.signInFrom(hotel, a.username, "recoveryLoginKey", a.recoveryKey))
}

// An address the account signed in from is known by its network, for IPv6.
func TestKnownIPv6Network(t *testing.T) {
	e, a := newLockoutEnv(t)
	expectStatus(t, 201, e.signInFrom("2001:db8:1:2::1", a.username, "loginKey", a.loginKey))
	for i := 0; i < 100; i++ {
		expectStatus(t, 401, e.signInFrom(cheats+fmt.Sprint(1+i/10), a.username, "loginKey", newKey()))
	}
	expectStatus(t, 201, e.signInFrom("2001:db8:1:2:aaaa::9", a.username, "loginKey", a.loginKey))
	expectStatus(t, 429, e.signInFrom("2001:db8:1:3::1", a.username, "loginKey", a.loginKey))
}

// The limits give away nothing about which usernames exist.
func TestLimitsDontTellWhichUsernamesExist(t *testing.T) {
	e, _ := newLockoutEnv(t)
	try := func(username string) (statuses []int, last string) {
		for i := 0; i < 125; i++ {
			r := e.do("POST", "/v2/sessions", "", signInBody(username, newKey(), newKey()), "X-Real-IP", cheats+fmt.Sprint(1+i/12))
			statuses, last = append(statuses, r.status), string(r.body)
		}
		return
	}
	real, realBody := try("JaneDoe88")
	none, noneBody := try("nobody_here")
	if fmt.Sprint(real) != fmt.Sprint(none) || realBody != noneBody {
		t.Fatalf("answers differ:\n%v %s\n%v %s", real, realBody, none, noneBody)
	}
}

// Someone signed in can always confirm a change with the password, such as signing out a stolen phone, whatever
// strangers have tried. The thief's own wrong passwords block only the stolen phone.
func TestConfirmingOnASignedInDevice(t *testing.T) {
	e, a := newLockoutEnv(t)
	stolen, stolenID := e.signIn(a)
	for i := 0; i < 100; i++ {
		e.signInFrom(cheats+fmt.Sprint(1+i/10), a.username, "loginKey", newKey())
	}
	password := func(device, current string) resp {
		return e.do("PUT", "/v2/account/password", device, fmt.Sprintf(`{"currentLoginKey":%q,"newLoginKeyHash":%q,"wrappedByPassword":%q}`,
			current, hashOf(a.loginKey), encode(randomBytes(60))))
	}
	for i := 0; i < FailedSignInsPerHour; i++ {
		expect(t, 401, password(stolen, newKey()))
	}
	expect(t, 429, password(stolen, newKey()))
	expect(t, 429, e.do("DELETE", "/v2/account", stolen, `{"currentLoginKey":"`+a.loginKey+`"}`))
	expect(t, 204, password(a.key, a.loginKey))

	// A browser session is counted apart too.
	proof := `{"currentLoginKey":"` + a.loginKey + `"}`
	from := func(ip string) string {
		r := e.do("POST", "/account/session", "", fmt.Sprintf(`{"username":%q,"loginKey":%q}`, a.username, a.loginKey), portalHeader, "1", "X-Real-IP", ip)
		expect(t, 201, r)
		return cookieValue(t, r)
	}
	left, mine := from(home), from(home)
	for i := 0; i < FailedSignInsPerHour; i++ {
		expect(t, 401, e.portalDo("DELETE", "/account/api/devices/"+stolenID, left, `{"currentLoginKey":"`+newKey()+`"}`))
	}
	expect(t, 429, e.portalDo("DELETE", "/account/api/devices/"+stolenID, left, proof))
	expect(t, 404, e.portalDo("DELETE", "/account/api/devices/"+newReader(), mine, proof))
	expect(t, 204, e.do("DELETE", "/v2/account/devices/"+stolenID, a.key, proof))
	expect(t, 401, e.do("GET", "/v2/account", stolen, nil))
}

// Wrong passwords sent at the same moment can't pass the limit together.
func TestParallelGuessesStayInTheLimit(t *testing.T) {
	e, a := newLockoutEnv(t)
	var wg sync.WaitGroup
	statuses := make(chan int, 40)
	for i := 0; i < cap(statuses); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- e.signInFrom(cheats+"1", a.username, "loginKey", newKey())
		}()
	}
	wg.Wait()
	close(statuses)
	checked := 0
	for s := range statuses {
		if s == 401 {
			checked++
		}
	}
	if checked != FailedSignInsPerHour {
		t.Fatalf("%d guesses checked, want %d", checked, FailedSignInsPerHour)
	}
}

func expectStatus(t *testing.T, want, got int) {
	t.Helper()
	if got != want {
		t.Fatalf("status %d, want %d", got, want)
	}
}
