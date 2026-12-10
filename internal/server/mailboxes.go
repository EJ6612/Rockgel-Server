// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// Mailbox roles. Each phone has its own key (docs/sync-protocol.md), and each key's access to a mailbox
// is a grant with one role.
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

func mailboxID(r *http.Request) ([]byte, error) {
	id, ok := decode(r.PathValue("mailbox"), 32)
	if !ok {
		return nil, errNotFound("no such mailbox")
	}
	return id, nil
}

func readerID(text string) ([]byte, error) {
	id, ok := decode(text, 16)
	if !ok {
		return nil, errBadRequest("reader id must be 16 bytes, base64url")
	}
	return id, nil
}

func roleOf(ctx context.Context, tx pgx.Tx, mailbox, key []byte) (string, error) {
	var role string
	err := tx.QueryRow(ctx, "SELECT role FROM mailbox_grants WHERE mailbox_id = $1 AND key_hash = $2", mailbox, key).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// authorize: 401 for an unknown key (including one forgotten after its mailbox was deleted), 403 for a
// backup key or one with no suitable grant here (a vendor's key on the group mailbox), 404 for no mailbox.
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

// createMailbox: the caller's key becomes the owner.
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

// deleteMailbox deletes it with everything in it, e.g. when a member is removed (R11.6f).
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

// grant lets another phone's key use this mailbox. Only the key's hash is sent; the server never sees the key.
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

// revoke takes a key's access away, e.g. when a phone is removed or a vendor unlinked (R11.6f).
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

// addReader registers a receiving device. It gets messages sent from now on; messages are kept until every
// registered device has acknowledged them (R11.9b).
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

// sendMessage stores one encrypted, signed message.
func (s *Server) sendMessage(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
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

// fetchMessages returns messages after a sequence number, oldest first. Nothing else: no sender, no time.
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
		rows, err := tx.Query(ctx, "SELECT seq, body FROM messages WHERE mailbox_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
			mailbox, after, limit+1)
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
	if len(list.Messages) > limit {
		list.Messages, list.More = list.Messages[:limit], true
	}
	writeJSON(w, http.StatusOK, list)
	return nil
}

// ack records that a device has everything up to upTo, then deletes messages every device has.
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
