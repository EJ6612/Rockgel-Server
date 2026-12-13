// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The login pepper (docs/cloud-api.md, "Keys made from the password").
//
// Devices send SHA-256(loginKey) when an account is made and the login key itself when signing in. With a
// pepper, the server stores HMAC-SHA256(pepper, "rockgel/login-hash" || SHA-256(key)) instead of the plain
// hash, for the login key and the recovery login key alike. The pepper is kept in a file outside the
// database, so a copy of the database alone can't be used to test password guesses.
//
// The stored value is computed from the plain hash, so a server that had no pepper can key every existing
// hash at start-up without anyone signing in again. The reverse isn't possible: once keyed, the hashes need
// the same pepper for as long as the accounts exist.

// PepperBytes is the size of a pepper made by the server.
const PepperBytes = 32

const pepperCheckSetting = "login_pepper_check"

// LoadLoginPepper reads the pepper from path, a file holding it as hexadecimal. If there is no file yet, it
// makes one with a new random pepper, readable only by the server's own user. An empty path means no pepper.
func LoadLoginPepper(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case err == nil:
		pepper := randomBytes(PepperBytes)
		_, err = f.WriteString(hex.EncodeToString(pepper) + "\n")
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
			return nil, fmt.Errorf("making the login pepper file %s: %w", path, err)
		}
		return pepper, nil
	case !errors.Is(err, fs.ErrExist):
		return nil, fmt.Errorf("making the login pepper file %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the login pepper file: %w", err)
	}
	pepper, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(pepper) < PepperBytes {
		return nil, fmt.Errorf("the login pepper file %s must hold at least %d bytes as hexadecimal", path, PepperBytes)
	}
	return pepper, nil
}

// keyedHash is what the database holds for a login or recovery key whose SHA-256 hash is h.
func keyedHash(pepper, h []byte) []byte {
	if pepper == nil {
		return h
	}
	m := hmac.New(sha256.New, pepper)
	m.Write([]byte("rockgel/login-hash"))
	m.Write(h)
	return m.Sum(nil)
}

func pepperCheck(pepper []byte) []byte {
	m := hmac.New(sha256.New, pepper)
	m.Write([]byte("rockgel/login-pepper-check"))
	return m.Sum(nil)
}

// PrepareLoginPepper runs at start-up, after Migrate. The first time the server is given a pepper, it keys
// every stored login and recovery key hash with it. Afterwards it refuses to go on without the same pepper,
// because nobody could sign in: better to stop with a clear message than to answer every sign-in with 401.
func PrepareLoginPepper(ctx context.Context, pool *pgxpool.Pool, pepper []byte) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7426346)"); err != nil { // one server at a time
			return err
		}
		var check []byte
		err := tx.QueryRow(ctx, "SELECT value FROM server_settings WHERE setting = $1", pepperCheckSetting).Scan(&check)
		switch {
		case err == nil:
			if pepper == nil {
				return errors.New("the stored login hashes are keyed with a pepper, but none was given: " +
					"set ROCKGEL_LOGIN_PEPPER_FILE to the file holding it")
			}
			if !hmac.Equal(check, pepperCheck(pepper)) {
				return errors.New("the login pepper is not the one the stored login hashes were keyed with: " +
					"restore the original pepper file")
			}
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if pepper == nil {
			return nil // plain SHA-256 hashes, as before
		}
		rows, err := tx.Query(ctx, "SELECT id, login_hash, recovery_hash FROM accounts FOR UPDATE")
		if err != nil {
			return err
		}
		type hashes struct{ id, login, recovery []byte }
		all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (hashes, error) {
			var h hashes
			return h, r.Scan(&h.id, &h.login, &h.recovery)
		})
		if err != nil {
			return err
		}
		for _, h := range all {
			if _, err := tx.Exec(ctx, "UPDATE accounts SET login_hash = $1, recovery_hash = $2 WHERE id = $3",
				keyedHash(pepper, h.login), keyedHash(pepper, h.recovery), h.id); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "INSERT INTO server_settings (setting, value) VALUES ($1, $2)", pepperCheckSetting, pepperCheck(pepper))
		return err
	})
}
