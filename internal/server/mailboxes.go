// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// Sync mailboxes (SRS R11.4b, R11.8a). Phones exchange encrypted, signed changes through mailboxes whose
// ids come from secrets the server never has. The group has one mailbox, each vendor another (R11.6c),
// and each member a personal inbox for receiving a new group secret after a removal (R11.6f). The
// server can't read messages and can't add anyone to a group (R11.6g): only an owner's phone can grant
// a key access.

// Mailbox roles. Each phone has its own key (docs/sync-protocol.md), and each key's access to a mailbox
// is a grant with one role. The roles follow R11.1: partners own the group mailbox, the Day-of
// Coordinator writes to it, viewers only read it, and a vendor only reads their own vendor mailbox.
const (
	roleOwner  = "owner"  // send, fetch, acknowledge, manage readers and grants, delete the mailbox
	roleWriter = "writer" // send, fetch, acknowledge, manage its reader ids (the Day-of Coordinator)
	roleReader = "reader" // fetch and acknowledge (viewers; a vendor on their vendor mailbox)
	roleSender = "sender" // send only (the group, on a member's personal inbox)
)

var (
	canSend   = []string{roleOwner, roleWriter, roleSender}
	canRead   = []string{roleOwner, roleWriter, roleReader}
	ownerOnly = []string{roleOwner}
)

// Request and response bodies (docs/cloud-api.md).
type grantRequest struct {
	Role string `json:"role"`
}
type sentBody struct {
	Seq int64 `json:"seq"`
}
type messageBody struct {
	Seq  int64  `json:"seq"`
	Body string `json:"body"`
}
type messageList struct {
	Messages []messageBody `json:"messages"`
	More     bool          `json:"more"`
}
type ackRequest struct {
	Reader string `json:"reader"`
	UpTo   int64  `json:"upTo"`
}
type readerBody struct {
	AckedSeq int64 `json:"ackedSeq"`
}

// mailboxID is the {mailbox} in the path: 32 bytes, base64url. A malformed id is a mailbox that doesn't exist.
func mailboxID(r *http.Request) ([]byte, error) {
	id, ok := decode(r.PathValue("mailbox"), 32)
	if !ok {
		return nil, errNotFound("no such mailbox")
	}
	return id, nil
}

// readerID parses a reader id: 16 random bytes a phone picks for itself (R11.4b).
func readerID(text string) ([]byte, error) {
	id, ok := decode(text, 16)
	if !ok {
		return nil, errBadRequest("reader id must be 16 bytes, base64url")
	}
	return id, nil
}

// roleOf is key's role on mailbox, or "" if it has none.
func roleOf(ctx context.Context, tx pgx.Tx, mailbox, key []byte) (string, error) {
	var role string
	err := tx.QueryRow(ctx, "SELECT role FROM mailbox_grants WHERE mailbox_id = $1 AND key_hash = $2", mailbox, key).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// authorize checks that key may do something needing one of the allowed roles on mailbox, and marks the
// mailbox as used today (for R11.9d). It answers 401 for an unknown key, including one forgotten after
// its last grant was removed (Table 4.7, "Fetch a mailbox with the old key after a member is removed");
// 403 for a backup key or one with no suitable grant here (Table 4.7, "Fetch the group mailbox with a
// vendor's key"); 404 for no such mailbox.
func (s *Server) authorize(ctx context.Context, tx pgx.Tx, mailbox, key []byte, allowed []string) error {
	if err := s.requireKey(ctx, tx, key, kindSync); err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM mailboxes WHERE id = $1)", mailbox).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errNotFound("no such mailbox")
	}
	role, err := roleOf(ctx, tx, mailbox, key)
	if err != nil {
		return err
	}
	if role == "" {
		return errForbidden("this key may not use this mailbox")
	}
	ok := false
	for _, a := range allowed {
		ok = ok || a == role
	}
	if !ok {
		return errForbidden("this key may not do that on this mailbox")
	}
	day := s.today()
	_, err = exec(ctx, tx, "UPDATE mailboxes SET last_used_on = $1 WHERE id = $2 AND last_used_on <> $1", day, mailbox)
	return err
}

// requireAnOwner refuses a change that would leave the mailbox with nobody able to manage it.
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

// pruneAcknowledged deletes messages every registered reader has acknowledged (R11.9b).
func pruneAcknowledged(ctx context.Context, tx pgx.Tx, mailbox []byte) error {
	_, err := exec(ctx, tx, `
		DELETE FROM messages
		WHERE mailbox_id = $1
		  AND seq <= (SELECT min(acked_seq) FROM mailbox_readers WHERE mailbox_id = $1)`, mailbox)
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

// createMailbox makes a mailbox, and the caller's key becomes its owner. Creating it again with the same
// owner key answers 200, so a phone can retry safely; anyone else gets 409.
func (s *Server) createMailbox(w http.ResponseWriter, r *http.Request) error {
	created := false
	err := s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if err := s.registerKey(ctx, tx, key, kindSync); err != nil {
			return err
		}
		n, err := exec(ctx, tx,
			"INSERT INTO mailboxes (id, created_at, last_used_on) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING",
			mailbox, s.now(), s.today())
		if err != nil {
			return err
		}
		if n == 1 {
			created = true
			_, err = exec(ctx, tx, "INSERT INTO mailbox_grants (mailbox_id, key_hash, role) VALUES ($1, $2, 'owner')", mailbox, key)
			return err
		}
		role, err := roleOf(ctx, tx, mailbox, key)
		if err == nil && role != roleOwner {
			return errConflict("mailbox already exists")
		}
		return err
	})
	if err != nil {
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
// (R11.6f). Keys left with no mailbox are forgotten, so the removed phone gets 401 from then on.
func (s *Server) deleteMailbox(w http.ResponseWriter, r *http.Request) error {
	err := s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if err := s.authorize(ctx, tx, mailbox, key, ownerOnly); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, "DELETE FROM mailboxes WHERE id = $1", mailbox); err != nil {
			return err
		}
		_, err := forgetOrphanSyncKeys(ctx, tx)
		return err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// grant lets another phone's key use this mailbox with a role, or changes its role. Only the key's hash
// is sent: the server never sees the key itself (R11.8b). Owners only.
func (s *Server) grant(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	other, ok := decode(r.PathValue("keyHash"), 32)
	if !ok {
		return errBadRequest("keyHash must be 32 bytes, base64url")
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
	err = s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if err := s.authorize(ctx, tx, mailbox, key, ownerOnly); err != nil {
			return err
		}
		kind, err := keyKind(ctx, tx, other)
		if err != nil {
			return err
		}
		if kind == kindBackup {
			return errConflict("that key is a backup key")
		}
		if err := s.registerKey(ctx, tx, other, kindSync); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, `
			INSERT INTO mailbox_grants (mailbox_id, key_hash, role) VALUES ($1, $2, $3)
			ON CONFLICT (mailbox_id, key_hash) DO UPDATE SET role = EXCLUDED.role`, mailbox, other, req.Role); err != nil {
			return err
		}
		return requireAnOwner(ctx, tx, mailbox)
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// revoke takes a key's access away, e.g. when a vendor is unlinked or removed (R11.6f). Owners only.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) error {
	err := s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		other, ok := decode(r.PathValue("keyHash"), 32)
		if !ok {
			return errBadRequest("keyHash must be 32 bytes, base64url")
		}
		if err := s.authorize(ctx, tx, mailbox, key, ownerOnly); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, "DELETE FROM mailbox_grants WHERE mailbox_id = $1 AND key_hash = $2", mailbox, other); err != nil {
			return err
		}
		if err := requireAnOwner(ctx, tx, mailbox); err != nil {
			return err
		}
		_, err := forgetOrphanSyncKeys(ctx, tx)
		return err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// addReader registers a phone's reader id (R11.4b). It gets messages sent from now on; messages are kept
// until every registered reader has acknowledged them, or 30 days (R11.9b). Registering again is harmless.
func (s *Server) addReader(w http.ResponseWriter, r *http.Request) error {
	var acked int64
	err := s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		reader, err := readerID(r.PathValue("reader"))
		if err != nil {
			return err
		}
		if err := s.authorize(ctx, tx, mailbox, key, canRead); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, `
			INSERT INTO mailbox_readers (mailbox_id, reader_id, acked_seq)
			SELECT id, $1, next_seq - 1 FROM mailboxes WHERE id = $2
			ON CONFLICT (mailbox_id, reader_id) DO NOTHING`, reader, mailbox); err != nil {
			return err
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

// removeReader drops a reader id, e.g. when a phone leaves, so messages no longer wait for it.
func (s *Server) removeReader(w http.ResponseWriter, r *http.Request) error {
	err := s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		reader, err := readerID(r.PathValue("reader"))
		if err != nil {
			return err
		}
		if err := s.authorize(ctx, tx, mailbox, key, canRead); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, "DELETE FROM mailbox_readers WHERE mailbox_id = $1 AND reader_id = $2", mailbox, reader); err != nil {
			return err
		}
		return pruneAcknowledged(ctx, tx, mailbox)
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// sendMessage stores one encrypted, signed message (R11.4b, R11.6a), up to 4 MiB (R11.8d).
func (s *Server) sendMessage(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	// Check the key before reading up to 4 MiB, so only phones allowed to send can make the server hold a
	// message in memory. The check is repeated below, in the transaction that stores it.
	if err := s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		return s.authorize(ctx, tx, mailbox, key, canSend)
	}); err != nil {
		return err
	}
	if err := s.reserveStorage(r.Context(), claimedSize(r, MaxMessageBytes)); err != nil {
		return err
	}
	body, err := readBody(w, r, MaxMessageBytes)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return errBadRequest("empty message")
	}
	var seq int64
	err = s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if err := s.authorize(ctx, tx, mailbox, key, canSend); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "UPDATE mailboxes SET next_seq = next_seq + 1 WHERE id = $1 RETURNING next_seq - 1",
			mailbox).Scan(&seq); err != nil {
			return err
		}
		_, err := exec(ctx, tx, "INSERT INTO messages (mailbox_id, seq, created_at, body) VALUES ($1, $2, $3, $4)",
			mailbox, seq, s.now(), body)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, sentBody{seq})
	return nil
}

// fetchMessages returns messages after a sequence number, oldest first, with nothing else: no sender, no
// time (R11.4b). A page holds at most `limit` messages and about 1 MiB, so memory stays small however
// big the messages are; `more` says there are further messages to fetch.
func (s *Server) fetchMessages(w http.ResponseWriter, r *http.Request) error {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = MaxMessagesPerFetch
	}
	limit = min(max(limit, 1), MaxMessagesPerFetch)
	list := messageList{Messages: []messageBody{}}
	err = s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if err := s.authorize(ctx, tx, mailbox, key, canRead); err != nil {
			return err
		}
		// First the sizes, to choose how many messages fit in the page.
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
		last, total := int64(-1), int64(0)
		for i, m := range waiting {
			if i == limit || (i > 0 && total+m.Size > maxFetchBytes) {
				list.More = true
				break
			}
			last, total = m.Seq, total+m.Size
		}
		if last < 0 {
			return nil
		}
		// Then the messages themselves.
		rows, err = tx.Query(ctx, "SELECT seq, body FROM messages WHERE mailbox_id = $1 AND seq > $2 AND seq <= $3 ORDER BY seq",
			mailbox, after, last)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m messageBody
			var b []byte
			if err := rows.Scan(&m.Seq, &b); err != nil {
				return err
			}
			m.Body = encode(b)
			list.Messages = append(list.Messages, m)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, list)
	return nil
}

// ack records that a reader has everything up to upTo, then deletes messages every reader of the mailbox
// has (R11.9b). An ack past the newest message counts as the newest.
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
		if err := s.authorize(ctx, tx, mailbox, key, canRead); err != nil {
			return err
		}
		n, err := exec(ctx, tx, `
			UPDATE mailbox_readers r
			SET acked_seq = GREATEST(r.acked_seq, LEAST($1, m.next_seq - 1))
			FROM mailboxes m
			WHERE m.id = r.mailbox_id AND r.mailbox_id = $2 AND r.reader_id = $3`, req.UpTo, mailbox, reader)
		if err != nil {
			return err
		}
		if n == 0 {
			return errNotFound("reader not registered on this mailbox")
		}
		return pruneAcknowledged(ctx, tx, mailbox)
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
