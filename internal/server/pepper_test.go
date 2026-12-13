// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// storedHashes reads an account's login and recovery hashes straight from the database.
func (e *testEnv) storedHashes(a *testAccount) (login, recovery []byte) {
	e.t.Helper()
	id, _ := decode(a.id, 16)
	if err := e.pool.QueryRow(context.Background(), "SELECT login_hash, recovery_hash FROM accounts WHERE id = $1", id).
		Scan(&login, &recovery); err != nil {
		e.t.Fatal(err)
	}
	return login, recovery
}

func plainHash(key string) []byte { k, _ := decode(key, 32); return sum256(k) }

func recoverySignIn(e *testEnv, a *testAccount) resp {
	return e.do("POST", "/v2/sessions", "", fmt.Sprintf(`{"username":%q,"recoveryLoginKey":%q,"device":%s}`,
		a.username, a.recoveryKey, deviceJSON(newReader(), newKey(), "x")))
}

// With a pepper, the database doesn't hold the hash the device sent, so a copy of it can't be used to test
// password guesses without the pepper file too.
func TestStoredHashesAreKeyed(t *testing.T) {
	e := newEnv(t, 0)
	a := e.newAccount("JaneDoe88")
	login, recovery := e.storedHashes(a)
	if bytes.Equal(login, plainHash(a.loginKey)) || bytes.Equal(recovery, plainHash(a.recoveryKey)) {
		t.Fatal("the database holds the plain SHA-256 hash")
	}
	if !bytes.Equal(login, keyedHash(testPepper, plainHash(a.loginKey))) {
		t.Fatal("the login hash isn't keyed with the pepper")
	}
	e.signIn(a)
	expect(t, 201, recoverySignIn(e, a))

	// A new password and recovery code are keyed too.
	newLogin, newRecovery := newKey(), newKey()
	expect(t, 204, e.do("PUT", "/v2/account/password", a.key, fmt.Sprintf(`{"currentLoginKey":%q,"newLoginKeyHash":%q,"wrappedByPassword":%q}`,
		a.loginKey, hashOf(newLogin), encode(randomBytes(60)))))
	expect(t, 204, e.do("PUT", "/v2/account/recovery", a.key, fmt.Sprintf(`{"currentLoginKey":%q,"recoveryKeyHash":%q,"wrappedByRecovery":%q}`,
		newLogin, hashOf(newRecovery), encode(randomBytes(60)))))
	a.loginKey, a.recoveryKey = newLogin, newRecovery
	login, recovery = e.storedHashes(a)
	if !bytes.Equal(login, keyedHash(testPepper, plainHash(newLogin))) ||
		!bytes.Equal(recovery, keyedHash(testPepper, plainHash(newRecovery))) {
		t.Fatal("a changed hash isn't keyed with the pepper")
	}
	e.signIn(a)
	expect(t, 201, recoverySignIn(e, a))

	// Sending the stored value as the key gets nowhere.
	expect(t, 401, e.do("POST", "/v2/sessions", "", signInBody(a.username, encode(login), newKey())))
}

// A server that had no pepper keys the existing hashes the first time it is given one, and everyone can still
// sign in. After that it won't start without the same pepper.
func TestAddingAPepperLater(t *testing.T) {
	cfg := generous(Config{MaxBackupTransfers: 4})
	cfg.LoginPepper = nil
	e := startEnv(t, 0, cfg)
	a := e.newAccount("JaneDoe88")
	b := e.newAccount("JohnDoe77")
	if login, _ := e.storedHashes(a); !bytes.Equal(login, plainHash(a.loginKey)) {
		t.Fatal("without a pepper the plain hash is stored, as before")
	}

	pepper := randomBytes(PepperBytes)
	cfg.LoginPepper = pepper
	e.restart(0, cfg)
	for _, acc := range []*testAccount{a, b} {
		login, recovery := e.storedHashes(acc)
		if !bytes.Equal(login, keyedHash(pepper, plainHash(acc.loginKey))) ||
			!bytes.Equal(recovery, keyedHash(pepper, plainHash(acc.recoveryKey))) {
			t.Fatalf("%s's hashes weren't keyed", acc.username)
		}
		e.signIn(acc)
		expect(t, 201, recoverySignIn(e, acc))
	}

	// Starting again with the same pepper changes nothing.
	before, _ := e.storedHashes(a)
	e.restart(0, cfg)
	if after, _ := e.storedHashes(a); !bytes.Equal(before, after) {
		t.Fatal("the hashes were keyed twice")
	}
	e.signIn(a)

	// Without it, or with another, the server refuses to start rather than turn every sign-in away.
	ctx := context.Background()
	if err := PrepareLoginPepper(ctx, e.pool, nil); err == nil || !strings.Contains(err.Error(), "none was given") {
		t.Fatalf("no pepper: %v", err)
	}
	if err := PrepareLoginPepper(ctx, e.pool, randomBytes(PepperBytes)); err == nil || !strings.Contains(err.Error(), "not the one") {
		t.Fatalf("another pepper: %v", err)
	}
	// Nothing was changed by the refusals.
	if after, _ := e.storedHashes(a); !bytes.Equal(before, after) {
		t.Fatal("a refused start changed the hashes")
	}
}

func TestLoadLoginPepper(t *testing.T) {
	if p, err := LoadLoginPepper(""); p != nil || err != nil {
		t.Fatalf("no path: %v, %v", p, err)
	}
	path := filepath.Join(t.TempDir(), "login-pepper")
	made, err := LoadLoginPepper(path)
	if err != nil || len(made) != PepperBytes {
		t.Fatalf("made %d bytes, %v", len(made), err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, %v", info.Mode(), err)
	}
	again, err := LoadLoginPepper(path)
	if err != nil || !bytes.Equal(made, again) {
		t.Fatal("the pepper changed when read again")
	}

	for _, bad := range []string{"not hex\n", "abcd\n", ""} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLoginPepper(path); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := LoadLoginPepper(filepath.Join(t.TempDir(), "missing", "login-pepper")); err == nil {
		t.Error("made a pepper in a folder that doesn't exist")
	}
}
