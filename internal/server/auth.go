// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// Access key kinds (R11.8b). A backup key comes from the recovery code (R11.7f); a sync key from a secret
// that never leaves the phone. A key is one kind or the other, never both.
const (
	kindBackup = "backup"
	kindSync   = "sync"
)

// authenticate counts the request against its key's rate limit, then returns SHA-256 of the key.
// A missing or malformed key gives 401 (R11.8d), and the 61st request in a minute gives 429 (Table 4.7).
// Whether the key is known is checked later, inside the request's transaction.
func (s *Server) authenticate(r *http.Request) ([]byte, error) {
	text, ok := bearerText(r)
	if !ok {
		return nil, errUnauthorized()
	}
	if err := s.limiter.check("key:" + encode(sum256([]byte(text)))); err != nil {
		return nil, err
	}
	key, ok := decode(text, keyBytes)
	if !ok {
		return nil, errUnauthorized()
	}
	return sum256(key), nil
}

// today is the current day in UTC. The server records only the day a key or mailbox was last used, which
// is all the 12-month rule needs (R11.9d) and says little about when phones are in use.
func (s *Server) today() time.Time {
	y, m, d := s.now().UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// keyKind is the stored kind of a key hash, or "" if the server has never seen it (or has forgotten it).
func keyKind(ctx context.Context, tx pgx.Tx, keyHash []byte) (string, error) {
	var kind string
	err := tx.QueryRow(ctx, "SELECT kind FROM access_keys WHERE key_hash = $1", keyHash).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return kind, err
}

// requireKey checks that keyHash is a known key of kind, and marks it used today (R11.9d). Unknown gives
// 401; the other kind gives 403.
func (s *Server) requireKey(ctx context.Context, tx pgx.Tx, keyHash []byte, kind string) error {
	got, err := keyKind(ctx, tx, keyHash)
	switch {
	case err != nil:
		return err
	case got == "":
		return errUnauthorized()
	case got != kind:
		if kind == kindSync {
			return errForbidden("this key is for cloud backup")
		}
		return errForbidden("this key is for sync")
	}
	day := s.today()
	_, err = exec(ctx, tx, "UPDATE access_keys SET last_used_on = $1 WHERE key_hash = $2 AND last_used_on <> $1", day, keyHash)
	return err
}

// registerKey records keyHash as a key of kind if it is new (R11.7f: no accounts, so a key exists once it
// is first used). A key of the other kind gives 403.
func (s *Server) registerKey(ctx context.Context, tx pgx.Tx, keyHash []byte, kind string) error {
	if _, err := exec(ctx, tx,
		"INSERT INTO access_keys (key_hash, kind, last_used_on) VALUES ($1, $2, $3) ON CONFLICT (key_hash) DO NOTHING",
		keyHash, kind, s.today()); err != nil {
		return err
	}
	return s.requireKey(ctx, tx, keyHash, kind)
}

// forgetOrphanSyncKeys deletes sync keys that open no mailbox. A key whose last grant is gone (its
// mailbox was deleted when a member was removed, or a vendor was removed) is forgotten, so any later
// request with it gets 401 (Table 4.7: "Fetch a mailbox with the old key after a member is removed").
func forgetOrphanSyncKeys(ctx context.Context, tx pgx.Tx) (int64, error) {
	return exec(ctx, tx, `
		DELETE FROM access_keys k
		WHERE k.kind = 'sync'
		  AND NOT EXISTS (SELECT 1 FROM mailbox_grants g WHERE g.key_hash = k.key_hash)`)
}
