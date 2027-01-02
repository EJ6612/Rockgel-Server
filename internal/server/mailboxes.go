// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// Sync mailboxes (SRS R11.4b, R11.8a). Devices exchange encrypted, signed changes through mailboxes whose
// ids come from secrets the server never has. A team has one group mailbox, each vendor account another
// (R11.6c), and each member a personal inbox for receiving a new group secret after a removal (R11.6f).
// The server can't read messages and can't add anyone to a group (R11.6g): only an owner can grant access.

// Mailbox roles (docs/cloud-api.md, Mailboxes). The roles follow R11.1: partners own the group mailbox, the
// Day-of Coordinator writes to it, viewers only read it, and a vendor only reads their own vendor mailbox.
const (
	roleOwner  = "owner"  // send, fetch, acknowledge, register readers, manage grants, delete the mailbox
	roleWriter = "writer" // send, fetch, acknowledge, register its readers (the Day-of Coordinator)
	roleReader = "reader" // fetch, acknowledge, register its readers (viewers; a vendor on their vendor mailbox)
	roleSender = "sender" // send only (an inbox send key, on a member's personal inbox)
)

// Mailbox kinds, fixed when a mailbox is created.
const (
	mailboxGroup  = "group"
	mailboxVendor = "vendor"
	mailboxInbox  = "inbox"
)

var (
	canSend   = []string{roleOwner, roleWriter, roleSender}
	canRead   = []string{roleOwner, roleWriter, roleReader}
	ownerOnly = []string{roleOwner}
)

// grantAllowed says whether a mailbox of kind may grant role to an account (toAccount) or to a plain key,
// so that partners, coordinators and vendors always use accounts (R12.1a). An inbox's owner is set only
// when it is created.
func grantAllowed(kind, role string, toAccount bool) bool {
	switch kind {
	case mailboxGroup:
		return role == roleReader || (role == roleOwner || role == roleWriter) && toAccount
	case mailboxVendor:
		return (role == roleOwner || role == roleReader) && toAccount
	case mailboxInbox:
		return role == roleSender && !toAccount
	}
	return false
}

// Request and response bodies (docs/cloud-api.md).
type createMailboxRequest struct {
	Kind string `json:"kind"`
}
type grantRequest struct {
	Role string `json:"role"`
}
type sentBody struct {
	Seq int64 `json:"seq"`
}
type ackRequest struct {
	Reader string `json:"reader"`
	UpTo   int64  `json:"upTo"`
}
type readerBody struct {
	AckedSeq int64 `json:"ackedSeq"`
}
type readerFor struct {
	AccountID string `json:"accountId"`
	DeviceID  string `json:"deviceId"`
	KeyHash   string `json:"keyHash"`
}
type memberAccount struct {
	AccountID string   `json:"accountId"`
	Username  string   `json:"username"`
	Role      string   `json:"role"`
	Devices   []string `json:"devices"`
}
type memberKey struct {
	KeyHash string `json:"keyHash"`
	Role    string `json:"role"`
}
type memberList struct {
	Accounts []memberAccount `json:"accounts"`
	Keys     []memberKey     `json:"keys"`
}

// mailboxID is the {mailbox} in the path: 32 bytes, base64url. A malformed id is a mailbox that doesn't exist.
func mailboxID(r *http.Request) ([]byte, error) {
	id, ok := decode(r.PathValue("mailbox"), 32)
	if !ok {
		return nil, errNotFound("no such mailbox")
	}
	return id, nil
}

// readerID parses a reader id: 16 random bytes a device picks for itself (R11.4b).
func readerID(text string) ([]byte, error) {
	id, ok := decode(text, 16)
	if !ok {
		return nil, errBadRequest("reader id must be 16 bytes, base64url")
	}
	return id, nil
}

// roleOf is the caller's role on mailbox, through its account or its plain key, or "" if it has none.
func roleOf(ctx context.Context, tx pgx.Tx, mailbox []byte, c *caller) (string, error) {
	var role string
	var err error
	if c.account != nil {
		err = tx.QueryRow(ctx, "SELECT role FROM mailbox_grants WHERE mailbox_id = $1 AND account_id = $2", mailbox, c.account).Scan(&role)
	} else {
		err = tx.QueryRow(ctx, "SELECT role FROM mailbox_grants WHERE mailbox_id = $1 AND key_hash = $2", mailbox, c.keyHash).Scan(&role)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// mailboxKind is the kind of mailbox, or "" if there is no such mailbox, and the account that made it, or nil
// for a viewer's inbox or once that account is gone.
func mailboxKind(ctx context.Context, tx pgx.Tx, mailbox []byte) (kind string, creator []byte, err error) {
	err = tx.QueryRow(ctx, "SELECT kind, created_by FROM mailboxes WHERE id = $1", mailbox).Scan(&kind, &creator)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, nil
	}
	return kind, creator, err
}

// access is a caller allowed on a mailbox, with its role, the mailbox's kind, and whose share of the server's
// storage and memory it uses.
type access struct {
	*caller
	role, kind string
	pays       payer
}

// mailboxPayer is whose share a mailbox uses; ip is the limitAddress of the request.
func mailboxPayer(kind string, mailbox, creator []byte, ip string) payer {
	switch {
	case creator != nil:
		return payer{account: creator}
	case kind == mailboxInbox:
		return payer{ip: ip} // a viewer's: only accounts make other kinds, and an account's inbox goes with it
	}
	return payer{account: mailbox}
}

// authorize checks that key may do something needing one of the allowed roles on mailbox, and marks the
// mailbox as used today (for R11.9d). It answers 401 for an unknown key, including one signed out or
// forgotten (Table 4.7, "Fetch a mailbox with the old key after a member is removed"); 403 for a key with
// no suitable grant here (Table 4.7, "Fetch the group mailbox with a vendor's key"); 404 for no such mailbox.
func (s *Server) authorize(ctx context.Context, tx pgx.Tx, r *http.Request, mailbox, key []byte, allowed []string) (*access, error) {
	c, err := s.loadCaller(ctx, tx, key)
	if err != nil {
		return nil, err
	}
	kind, creator, err := mailboxKind(ctx, tx, mailbox)
	if err != nil {
		return nil, err
	}
	if kind == "" {
		return nil, errNotFound("no such mailbox")
	}
	role, err := roleOf(ctx, tx, mailbox, c)
	if err != nil {
		return nil, err
	}
	if role == "" {
		return nil, errForbidden("this key may not use this mailbox")
	}
	if !slices.Contains(allowed, role) {
		return nil, errForbidden("this key may not do that on this mailbox")
	}
	day := s.today()
	_, err = exec(ctx, tx, "UPDATE mailboxes SET last_used_on = $1 WHERE id = $2 AND last_used_on <> $1", day, mailbox)
	return &access{c, role, kind, mailboxPayer(kind, mailbox, creator, s.limitAddress(r))}, err
}

// lockMailboxes makes changes to the same mailboxes take turns until the transaction ends. The fixed order keeps two
// transactions from waiting for each other.
func lockMailboxes(ctx context.Context, tx pgx.Tx, mailboxes [][]byte) error {
	_, err := exec(ctx, tx, "SELECT 1 FROM mailboxes WHERE id = ANY($1) ORDER BY id FOR UPDATE", mailboxes)
	return err
}

// changeAccess is authorize for an owner changing to's access to mailbox. Such changes take turns, and each is checked
// once the one before is done. Otherwise two owners removing each other at the same moment would each still count the
// other, and leave nobody able to manage the mailbox. The accounts are locked before the mailbox, as in deleteAccount.
func (s *Server) changeAccess(ctx context.Context, tx pgx.Tx, r *http.Request, mailbox, key []byte, to grantee) (*access, error) {
	if _, err := s.loadCaller(ctx, tx, key); err != nil {
		return nil, err
	}
	if to.account != nil {
		if _, err := exec(ctx, tx, "SELECT 1 FROM accounts WHERE id = $1 FOR KEY SHARE", to.account); err != nil {
			return nil, err
		}
	}
	if err := lockMailboxes(ctx, tx, [][]byte{mailbox}); err != nil {
		return nil, err
	}
	return s.authorize(ctx, tx, r, mailbox, key, ownerOnly)
}

// authorizeAndHold is authorize for a request that stores something in mailbox. Until its transaction ends the mailbox
// can't be deleted and nobody's access to it can change, so nothing is stored for someone who was just removed.
func (s *Server) authorizeAndHold(ctx context.Context, tx pgx.Tx, r *http.Request, mailbox, key []byte, allowed []string) (*access, error) {
	if _, err := s.loadCaller(ctx, tx, key); err != nil {
		return nil, err
	}
	if _, err := exec(ctx, tx, "SELECT 1 FROM mailboxes WHERE id = $1 FOR KEY SHARE", mailbox); err != nil {
		return nil, err
	}
	return s.authorize(ctx, tx, r, mailbox, key, allowed)
}

// requireAnOwner refuses a change that would leave the mailbox with nobody able to manage it. The change must have
// begun with changeAccess.
func requireAnOwner(ctx context.Context, tx pgx.Tx, mailbox []byte) error {
	var owners int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM mailbox_grants WHERE mailbox_id = $1 AND role = 'owner'", mailbox).Scan(&owners); err != nil {
		return err
	}
	if owners == 0 {
		return errConflict("a mailbox must keep at least one owner")
	}
	return nil
}

// pruneMailboxes deletes, in each mailbox, the messages every registered reader has acknowledged (R11.9b).
func pruneMailboxes(ctx context.Context, tx pgx.Tx, mailboxes [][]byte) error {
	if len(mailboxes) == 0 {
		return nil
	}
	_, err := exec(ctx, tx, `
		DELETE FROM messages m
		WHERE m.mailbox_id = ANY($1)
		  AND m.seq <= (SELECT min(acked_seq) FROM mailbox_readers r WHERE r.mailbox_id = m.mailbox_id)`, mailboxes)
	return err
}

// mailboxKey checks the rate limit and key, then parses the mailbox id. It runs before any body is read.
func (s *Server) mailboxKey(r *http.Request) (key, mailbox []byte, err error) {
	if key, err = s.authenticate(r); err != nil {
		return nil, nil, err
	}
	mailbox, err = mailboxID(r)
	return key, mailbox, err
}

// mailboxTx runs fn in one transaction for a request already checked by mailboxKey.
func (s *Server) mailboxTx(r *http.Request, key, mailbox []byte, fn func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error) error {
	return s.inTx(r.Context(), func(tx pgx.Tx) error { return fn(r.Context(), tx, key, mailbox) })
}

// mailboxCall is the shape of a mailbox request with no body: rate limit and key, mailbox id, one transaction.
func (s *Server) mailboxCall(r *http.Request, fn func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	return s.mailboxTx(r, key, mailbox, fn)
}

// createMailbox makes a mailbox of a kind, owned by the caller's account, or for an inbox by a viewer's
// device key. Creating it again as its owner answers 200, so a device can retry safely; anyone else, or
// another kind, gets 409.
func (s *Server) createMailbox(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	var req createMailboxRequest
	if err := readJSON(w, r, &req); err != nil {
		return err
	}
	if req.Kind != mailboxGroup && req.Kind != mailboxVendor && req.Kind != mailboxInbox {
		return errBadRequest("kind must be group, vendor or inbox")
	}
	created := false
	undo := func() {}
	err = s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		undo() // a run before this one may have counted
		created, undo = false, func() {}
		var c *caller
		var err error
		if req.Kind == mailboxInbox {
			// A viewer's device key is first seen here, when it creates its inbox.
			if kind, err := keyKind(ctx, tx, key); err != nil {
				return err
			} else if kind == "" {
				if err := s.registerPlainKey(ctx, tx, key); err != nil {
					return err
				}
			}
			c, err = s.loadCaller(ctx, tx, key)
		} else {
			c, err = s.requireAccount(ctx, tx, key)
		}
		if err != nil {
			return err
		}
		n, err := exec(ctx, tx,
			"INSERT INTO mailboxes (id, kind, created_at, last_used_on, created_by) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING",
			mailbox, req.Kind, s.now(), s.today(), c.account)
		if err != nil {
			return err
		}
		if n == 0 {
			kind, _, err := mailboxKind(ctx, tx, mailbox)
			if err != nil {
				return err
			}
			role, err := roleOf(ctx, tx, mailbox, c)
			if err == nil && (role != roleOwner || kind != req.Kind) {
				return errConflict("mailbox already exists")
			}
			return err
		}
		created = true
		if req.Kind == mailboxInbox {
			var has bool
			if err := tx.QueryRow(ctx, `
				SELECT EXISTS (SELECT 1 FROM mailbox_grants g JOIN mailboxes m ON m.id = g.mailbox_id
				               WHERE (g.account_id = $1 OR g.key_hash = $2) AND g.role = 'owner' AND m.kind = 'inbox')`,
				c.account, c.keyHash).Scan(&has); err != nil {
				return err
			}
			if has {
				return errConflict("this account or device already has an inbox")
			}
		}
		if c.account != nil {
			if err := atMost(ctx, tx, MaxMailboxes, "this account has too many mailboxes; delete one first",
				"SELECT count(*) FROM mailboxes WHERE created_by = $1", c.account); err != nil {
				return err
			}
			_, err = exec(ctx, tx, "INSERT INTO mailbox_grants (mailbox_id, account_id, role) VALUES ($1, $2, 'owner')", mailbox, c.account)
		} else {
			// Nothing else limits people with no account: any new key can make an inbox.
			if undo, err = s.ipInboxes.take(s.limitAddress(r)); err != nil {
				return err
			}
			_, err = exec(ctx, tx, "INSERT INTO mailbox_grants (mailbox_id, key_hash, role) VALUES ($1, $2, 'owner')", mailbox, c.keyHash)
		}
		return err
	})
	if err != nil {
		if undo != nil {
			undo()
		}
		return err
	}
	if created {
		w.WriteHeader(http.StatusCreated)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	return nil
}

// deleteMailbox deletes it with everything in it, e.g. the old group mailbox once a member is removed
// (R11.6f). Plain keys left with no mailbox are forgotten, so a removed viewer gets 401 from then on.
func (s *Server) deleteMailbox(w http.ResponseWriter, r *http.Request) error {
	return noContent(w, s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if _, err := s.authorize(ctx, tx, r, mailbox, key, ownerOnly); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, "DELETE FROM mailboxes WHERE id = $1", mailbox); err != nil {
			return err
		}
		_, err := forgetOrphanKeys(ctx, tx)
		return err
	}))
}

// grantee is the account or key a grant is for, from the path.
type grantee struct {
	account, key []byte
}

func parseGrantee(r *http.Request) (grantee, error) {
	if text := r.PathValue("accountId"); text != "" {
		id, ok := decode(text, 16)
		if !ok {
			return grantee{}, errNotFound("no such account")
		}
		return grantee{account: id}, nil
	}
	key, ok := decode(r.PathValue("keyHash"), 32)
	if !ok {
		return grantee{}, errBadRequest("keyHash must be 32 bytes, base64url")
	}
	return grantee{key: key}, nil
}

// grant lets an account, or a plain key, use this mailbox with a role, or changes its role. For a key only
// its hash is sent: the server never sees the key itself (R11.8b). Owners only.
func (s *Server) grant(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	to, err := parseGrantee(r)
	if err != nil {
		return err
	}
	var req grantRequest
	if err := readJSON(w, r, &req); err != nil {
		return err
	}
	switch req.Role {
	case roleOwner, roleWriter, roleReader, roleSender:
	default:
		return errBadRequest("role must be owner, writer, reader or sender")
	}
	return noContent(w, s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		acc, err := s.changeAccess(ctx, tx, r, mailbox, key, to)
		if err != nil {
			return err
		}
		if !grantAllowed(acc.kind, req.Role, to.account != nil) {
			return errConflict("a " + acc.kind + " mailbox can't grant that role to that")
		}
		if to.account != nil {
			var exists bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1)", to.account).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return errNotFound("no such account")
			}
			_, err = exec(ctx, tx, `
				INSERT INTO mailbox_grants (mailbox_id, account_id, role) VALUES ($1, $2, $3)
				ON CONFLICT (mailbox_id, account_id) WHERE account_id IS NOT NULL DO UPDATE SET role = EXCLUDED.role`,
				mailbox, to.account, req.Role)
		} else {
			if err := s.registerPlainKey(ctx, tx, to.key); err != nil {
				return err
			}
			_, err = exec(ctx, tx, `
				INSERT INTO mailbox_grants (mailbox_id, key_hash, role) VALUES ($1, $2, $3)
				ON CONFLICT (mailbox_id, key_hash) WHERE key_hash IS NOT NULL DO UPDATE SET role = EXCLUDED.role`,
				mailbox, to.key, req.Role)
		}
		if err != nil {
			return err
		}
		limit := MaxGrants
		if acc.kind == mailboxInbox {
			limit = MaxInboxGrants
		}
		if err := atMost(ctx, tx, limit, "too many accounts and keys may use this mailbox; remove one first",
			"SELECT count(*) FROM mailbox_grants WHERE mailbox_id = $1", mailbox); err != nil {
			return err
		}
		return requireAnOwner(ctx, tx, mailbox)
	}))
}

// revoke takes an account's or a key's access away, with its readers, e.g. when a vendor is removed
// (R11.6f). Owners only.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) error {
	return noContent(w, s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		to, err := parseGrantee(r)
		if err != nil {
			return err
		}
		if _, err := s.changeAccess(ctx, tx, r, mailbox, key, to); err != nil {
			return err
		}
		// The member's readers go with the grant: its devices can no longer fetch, so nothing should wait
		// for them.
		if to.account != nil {
			_, err = exec(ctx, tx, "DELETE FROM mailbox_grants WHERE mailbox_id = $1 AND account_id = $2", mailbox, to.account)
			if err == nil {
				_, err = exec(ctx, tx, `
					DELETE FROM mailbox_readers r USING access_keys k
					WHERE r.mailbox_id = $1 AND k.key_hash = r.device_key_hash AND k.account_id = $2`, mailbox, to.account)
			}
		} else {
			_, err = exec(ctx, tx, "DELETE FROM mailbox_grants WHERE mailbox_id = $1 AND key_hash = $2", mailbox, to.key)
			if err == nil {
				_, err = exec(ctx, tx, "DELETE FROM mailbox_readers WHERE mailbox_id = $1 AND device_key_hash = $2", mailbox, to.key)
			}
		}
		if err != nil {
			return err
		}
		if err := requireAnOwner(ctx, tx, mailbox); err != nil {
			return err
		}
		if _, err = forgetOrphanKeys(ctx, tx); err != nil {
			return err
		}
		return pruneMailboxes(ctx, tx, [][]byte{mailbox})
	}))
}

// members lists who may use the mailbox: accounts with their usernames, roles and signed-in devices, and
// plain keys (R12.4e, R12.7c). Devices use it to notice a signed-out device or a deleted account, which
// only the server knows.
func (s *Server) members(w http.ResponseWriter, r *http.Request) error {
	list := memberList{Accounts: []memberAccount{}, Keys: []memberKey{}}
	err := s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if _, err := s.authorize(ctx, tx, r, mailbox, key, canRead); err != nil {
			return err
		}
		var err error
		list, err = mailboxMembers(ctx, tx, mailbox)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, list)
	return nil
}

func mailboxMembers(ctx context.Context, tx pgx.Tx, mailbox []byte) (memberList, error) {
	list := memberList{Accounts: []memberAccount{}, Keys: []memberKey{}}
	rows, err := tx.Query(ctx, `
		SELECT a.id, a.username, g.role,
		       coalesce(array_agg(k.device_id ORDER BY k.signed_in_at) FILTER (WHERE k.device_id IS NOT NULL), '{}')
		FROM mailbox_grants g JOIN accounts a ON a.id = g.account_id
		LEFT JOIN access_keys k ON k.account_id = a.id
		WHERE g.mailbox_id = $1
		GROUP BY a.id, a.username, g.role ORDER BY a.username_lower`, mailbox)
	if err != nil {
		return list, err
	}
	for rows.Next() {
		var id []byte
		var devices [][]byte
		m := memberAccount{Devices: []string{}}
		if err := rows.Scan(&id, &m.Username, &m.Role, &devices); err != nil {
			rows.Close()
			return list, err
		}
		m.AccountID = encode(id)
		for _, d := range devices {
			m.Devices = append(m.Devices, encode(d))
		}
		list.Accounts = append(list.Accounts, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return list, err
	}
	rows, err = tx.Query(ctx, "SELECT key_hash, role FROM mailbox_grants WHERE mailbox_id = $1 AND key_hash IS NOT NULL ORDER BY key_hash", mailbox)
	if err != nil {
		return list, err
	}
	defer rows.Close()
	for rows.Next() {
		var k []byte
		var m memberKey
		if err := rows.Scan(&k, &m.Role); err != nil {
			return list, err
		}
		m.KeyHash = encode(k)
		list.Keys = append(list.Keys, m)
	}
	return list, rows.Err()
}

// addReader registers a device's reader id (R11.4b). It gets messages sent from now on; messages are kept
// until every registered reader has acknowledged them, or 30 days (R11.9b). Registering again is harmless.
// The reader belongs to the device that registers it, or, when an owner registers one for another member
// (body {"accountId", "deviceId"} or {"keyHash"}), to that member's device, and goes when that device is
// signed out or its key forgotten.
func (s *Server) addReader(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	reader, err := readerID(r.PathValue("reader"))
	if err != nil {
		return err
	}
	var target readerFor
	if r.ContentLength != 0 {
		if err := readJSON(w, r, &target); err != nil {
			return err
		}
	}
	var acked int64
	err = s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		acc, err := s.authorizeAndHold(ctx, tx, r, mailbox, key, canRead)
		if err != nil {
			return err
		}
		device := acc.keyHash
		if target != (readerFor{}) {
			if acc.role != roleOwner {
				return errForbidden("only an owner can register a reader for someone else")
			}
			if device, err = readerDevice(ctx, tx, mailbox, target); err != nil {
				return err
			}
		}
		added, err := exec(ctx, tx, `
			INSERT INTO mailbox_readers (mailbox_id, reader_id, device_key_hash, acked_seq)
			SELECT id, $1, $3, next_seq - 1 FROM mailboxes WHERE id = $2
			ON CONFLICT (mailbox_id, reader_id) DO NOTHING`, reader, mailbox, device)
		if err != nil {
			return err
		}
		if added > 0 {
			if err := atMost(ctx, tx, MaxReadersPerDevice, "that device has too many readers on this mailbox; remove one first",
				"SELECT count(*) FROM mailbox_readers WHERE mailbox_id = $1 AND device_key_hash = $2", mailbox, device); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, "SELECT acked_seq FROM mailbox_readers WHERE mailbox_id = $1 AND reader_id = $2",
			mailbox, reader).Scan(&acked)
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, readerBody{acked})
	return nil
}

// readerDevice finds the device key of another member's device that has access to mailbox, for an owner
// registering a reader for it. 409 if there is no such device with access.
func readerDevice(ctx context.Context, tx pgx.Tx, mailbox []byte, t readerFor) ([]byte, error) {
	var device []byte
	var err error
	if t.KeyHash != "" {
		k, ok := decode(t.KeyHash, 32)
		if !ok {
			return nil, errBadRequest("keyHash must be 32 bytes, base64url")
		}
		err = tx.QueryRow(ctx, "SELECT key_hash FROM mailbox_grants WHERE mailbox_id = $1 AND key_hash = $2 AND role <> 'sender'",
			mailbox, k).Scan(&device)
	} else {
		a, ok1 := decode(t.AccountID, 16)
		d, ok2 := decode(t.DeviceID, 16)
		if !ok1 || !ok2 {
			return nil, errBadRequest("accountId and deviceId must be 16 bytes, base64url")
		}
		err = tx.QueryRow(ctx, `
			SELECT k.key_hash FROM access_keys k JOIN mailbox_grants g ON g.account_id = k.account_id
			WHERE g.mailbox_id = $1 AND k.account_id = $2 AND k.device_id = $3 AND g.role <> 'sender'`,
			mailbox, a, d).Scan(&device)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errConflict("that device has no access to this mailbox")
	}
	return device, err
}

// removeReader drops a reader id, e.g. when a device leaves, so messages no longer wait for it. Only the
// reader's own device or an owner can drop it; anyone else's request changes nothing.
func (s *Server) removeReader(w http.ResponseWriter, r *http.Request) error {
	return noContent(w, s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		reader, err := readerID(r.PathValue("reader"))
		if err != nil {
			return err
		}
		acc, err := s.authorize(ctx, tx, r, mailbox, key, canRead)
		if err != nil {
			return err
		}
		if _, err := exec(ctx, tx, `
			DELETE FROM mailbox_readers WHERE mailbox_id = $1 AND reader_id = $2 AND (device_key_hash = $3 OR $4)`,
			mailbox, reader, acc.keyHash, acc.role == roleOwner); err != nil {
			return err
		}
		return pruneMailboxes(ctx, tx, [][]byte{mailbox})
	}))
}

// sendMessage stores one encrypted, signed message (R11.4b, R11.6a), up to 4 MiB (R11.8d), or 1 MiB in all for
// a personal inbox, which gets only new group secrets.
func (s *Server) sendMessage(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	// Check the key before reading up to 4 MiB, so only phones allowed to send can make the server hold a
	// message in memory. The check is repeated below, in the transaction that stores it.
	var acc *access
	if err := s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		acc, err = s.authorize(ctx, tx, r, mailbox, key, canSend)
		return err
	}); err != nil {
		return err
	}
	limit := int64(MaxMessageBytes)
	if acc.kind == mailboxInbox {
		limit = MaxInboxBytes
	}
	size, err := claimedSize(r, limit)
	if err != nil {
		return err
	}
	release, err := s.hold(w, r, acc.pays, size)
	if err != nil {
		return err
	}
	defer release()
	room, err := s.reserveStorage(r.Context(), acc.pays, size+rowOverhead)
	if err != nil {
		return err
	}
	defer room.close()
	body, err := readBody(w, r, limit)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return errBadRequest("empty message")
	}
	var seq int64
	err = s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if _, err := s.authorizeAndHold(ctx, tx, r, mailbox, key, canSend); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "UPDATE mailboxes SET next_seq = next_seq + 1 WHERE id = $1 RETURNING next_seq - 1",
			mailbox).Scan(&seq); err != nil {
			return err
		}
		if acc.kind == mailboxInbox { // the update above makes sends to one mailbox take turns
			var waiting int64
			if err := tx.QueryRow(ctx, "SELECT coalesce(sum(octet_length(body) + $2::bigint), 0) FROM messages WHERE mailbox_id = $1",
				mailbox, rowOverhead).Scan(&waiting); err != nil {
				return err
			}
			if waiting+int64(len(body)) > MaxInboxBytes {
				return apiErr(http.StatusInsufficientStorage, "that inbox is full until its messages are fetched")
			}
		}
		_, err := exec(ctx, tx, "INSERT INTO messages (mailbox_id, seq, created_at, body) VALUES ($1, $2, $3, $4)",
			mailbox, seq, s.now(), body)
		return err
	})
	if err != nil {
		return err
	}
	room.stored(int64(len(body)) + rowOverhead)
	writeJSON(w, http.StatusCreated, sentBody{seq})
	return nil
}

// storedMessage is one message as stored.
type storedMessage struct {
	Seq  int64
	Body []byte
}

// fetchMessages returns messages after a sequence number, oldest first, with nothing else: no sender, no
// time (R11.4b). A page holds at most `limit` messages and about 1 MiB, so memory stays small however
// big the messages are; `more` says there are further messages to fetch. With nothing waiting, as in most
// syncs, one short transaction answers it; otherwise the messages are read once there is memory for them.
func (s *Server) fetchMessages(w http.ResponseWriter, r *http.Request) error {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = MaxMessagesPerFetch
	}
	limit = min(max(limit, 1), MaxMessagesPerFetch)
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	// First the sizes, to choose how many messages fit in the page.
	var acc *access
	last, total, more := int64(-1), int64(0), false
	if err := s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if acc, err = s.authorize(ctx, tx, r, mailbox, key, canRead); err != nil {
			return err
		}
		rows, err := tx.Query(ctx,
			"SELECT seq, octet_length(body) FROM messages WHERE mailbox_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
			mailbox, after, limit+1)
		if err != nil {
			return err
		}
		type sized struct{ Seq, Size int64 }
		waiting, err := pgx.CollectRows(rows, pgx.RowToStructByPos[sized])
		if err != nil {
			return err
		}
		for i, m := range waiting {
			if i == limit || (i > 0 && total+m.Size > maxFetchBytes) {
				more = true
				break
			}
			last, total = m.Seq, total+m.Size
		}
		return nil
	}); err != nil {
		return err
	}
	if last < 0 {
		writeMessages(w, nil, false)
		return nil
	}
	// Then the messages themselves.
	release, err := s.hold(w, r, acc.pays, total)
	if err != nil {
		return err
	}
	defer release()
	var list []storedMessage
	if err := s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if _, err := s.authorize(ctx, tx, r, mailbox, key, canRead); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT seq, body FROM messages WHERE mailbox_id = $1 AND seq > $2 AND seq <= $3 ORDER BY seq",
			mailbox, after, last)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, pgx.RowToStructByPos[storedMessage])
		return err
	}); err != nil {
		return err
	}
	writeMessages(w, list, more)
	return nil
}

// writeMessages answers a fetch: {"messages": [{"seq", "body"}, ...], "more"}. The bodies are encoded as they
// are sent, since building the whole answer first would take several times their size in memory.
func writeMessages(w http.ResponseWriter, list []storedMessage, more bool) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	out := bufio.NewWriter(w) // keeps the first error and then writes nothing: the client has gone
	fmt.Fprint(out, `{"messages":[`)
	for i, m := range list {
		if i > 0 {
			fmt.Fprint(out, ",")
		}
		fmt.Fprintf(out, `{"seq":%d,"body":"`, m.Seq)
		body := base64.NewEncoder(base64.RawURLEncoding, out)
		_, _ = body.Write(m.Body)
		_ = body.Close()
		fmt.Fprint(out, `"}`)
	}
	fmt.Fprintf(out, `],"more":%t}`+"\n", more)
	_ = out.Flush()
}

// ack records that a reader has everything up to upTo, then deletes messages every reader of the mailbox
// has (R11.9b). An ack past the newest message counts as the newest. Only the reader's own device can
// acknowledge for it; another device's reader answers 404, as if it weren't registered.
func (s *Server) ack(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	var req ackRequest
	if err := readJSON(w, r, &req); err != nil {
		return err
	}
	reader, err := readerID(req.Reader)
	if err != nil {
		return err
	}
	err = s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		acc, err := s.authorize(ctx, tx, r, mailbox, key, canRead)
		if err != nil {
			return err
		}
		n, err := exec(ctx, tx, `
			UPDATE mailbox_readers r
			SET acked_seq = GREATEST(r.acked_seq, LEAST($1, m.next_seq - 1))
			FROM mailboxes m
			WHERE m.id = r.mailbox_id AND r.mailbox_id = $2 AND r.reader_id = $3 AND r.device_key_hash = $4`,
			req.UpTo, mailbox, reader, acc.keyHash)
		if err != nil {
			return err
		}
		if n == 0 {
			return errNotFound("reader not registered on this mailbox")
		}
		return pruneMailboxes(ctx, tx, [][]byte{mailbox})
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
