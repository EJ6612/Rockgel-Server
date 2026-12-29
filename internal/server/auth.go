// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Device key kinds (docs/cloud-api.md, Device keys). An account device key belongs to a device signed into
// an account and can use everything the account can. A plain key is a viewer's device key or an inbox send
// key, and opens only the mailboxes granted to it.
const (
	kindAccount = "account"
	kindKey     = "key"
)

// caller is who a request comes from, once its key has been checked.
type caller struct {
	keyHash    []byte
	account    []byte // nil for a plain key
	deviceID   []byte
	deviceName string
}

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

// today is the current day in UTC. The server records only the day a key, account or mailbox was last used,
// which is all the clean-up needs (R11.9d) and says little about when devices are in use.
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

// loadCaller checks that keyHash is a known key and marks it, and its account, used today (R11.9d). An
// unknown key, including one signed out or forgotten, gives 401.
func (s *Server) loadCaller(ctx context.Context, tx pgx.Tx, keyHash []byte) (*caller, error) {
	c := caller{keyHash: keyHash}
	var name *string
	var used time.Time
	err := tx.QueryRow(ctx, "SELECT account_id, device_id, device_name, last_used_on FROM access_keys WHERE key_hash = $1",
		keyHash).Scan(&c.account, &c.deviceID, &name, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errUnauthorized()
	}
	if err != nil {
		return nil, err
	}
	if name != nil {
		c.deviceName = *name
	}
	day := s.today()
	if !used.Equal(day) {
		if _, err := exec(ctx, tx, "UPDATE access_keys SET last_used_on = $1 WHERE key_hash = $2", day, keyHash); err != nil {
			return nil, err
		}
		if c.account != nil {
			if _, err := exec(ctx, tx, "UPDATE accounts SET last_used_on = $1 WHERE id = $2 AND last_used_on <> $1",
				day, c.account); err != nil {
				return nil, err
			}
		}
	}
	return &c, nil
}

// requireAccount is loadCaller for requests only an account can make: a plain key gets 403.
func (s *Server) requireAccount(ctx context.Context, tx pgx.Tx, keyHash []byte) (*caller, error) {
	c, err := s.loadCaller(ctx, tx, keyHash)
	if err != nil {
		return nil, err
	}
	if c.account == nil {
		return nil, errForbidden("this needs an account")
	}
	return c, nil
}

// registerPlainKey records keyHash as a plain key if it is new: a viewer's device key or an inbox send key
// exists once it is first used or granted. An account device key can't be used as one (409).
func (s *Server) registerPlainKey(ctx context.Context, tx pgx.Tx, keyHash []byte) error {
	if _, err := exec(ctx, tx,
		"INSERT INTO access_keys (key_hash, kind, last_used_on) VALUES ($1, 'key', $2) ON CONFLICT (key_hash) DO NOTHING",
		keyHash, s.today()); err != nil {
		return err
	}
	kind, err := keyKind(ctx, tx, keyHash)
	if err == nil && kind != kindKey {
		return errConflict("that key belongs to an account's device")
	}
	return err
}

// forgetOrphanKeys deletes plain keys that open no mailbox. A key whose last grant is gone (its mailbox was
// deleted when a member was removed) is forgotten, so any later request with it gets 401 (Table 4.7).
func forgetOrphanKeys(ctx context.Context, tx pgx.Tx) (int64, error) {
	return exec(ctx, tx, `
		DELETE FROM access_keys k
		WHERE k.kind = 'key'
		  AND NOT EXISTS (SELECT 1 FROM mailbox_grants g WHERE g.key_hash = k.key_hash)`)
}

// clientIP is the connecting device's IP address: from the proxy's header if one is configured, otherwise
// the connection's. It is used only for the sign-in history and the limits by IP address, and never logged.
func (s *Server) clientIP(r *http.Request) string {
	if s.ipHeader != "" {
		if v := strings.TrimSpace(strings.Split(r.Header.Get(s.ipHeader), ",")[0]); v != "" {
			if ip := net.ParseIP(v); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limitAddress is what the limits by IP address count: the network of the connecting address.
func (s *Server) limitAddress(r *http.Request) string { return network(s.clientIP(r)) }

// network is an IPv4 address itself, or the /64 network of an IPv6 address, since one home or server has a whole
// /64 to choose addresses from.
func network(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() && !a.Is4In6() {
		if network, err := a.WithZone("").Prefix(64); err == nil {
			return network.String()
		}
	}
	return ip
}
