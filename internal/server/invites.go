// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// Invites (SRS R11.2b–d, R11.8a): create, request, approve, decline, cancel.
//
// The invite link carries a one-time secret S that the server never sees (R11.6d). Both devices derive an
// invite token T from S; the server stores only SHA-256(T). Invites are made by a device signed into an
// account. The joining device may have no access to the team yet, so for its calls T itself is the
// credential. The join request and the approval are encrypted with keys from
// S, and nothing is shared until the inviter approves (R11.2d, R11.6g).
//
// An unknown, used, declined, cancelled or expired token all answer 410 Gone, so the server says nothing
// about which invites ever existed (Table 4.7, "Request an invite that was already used, or is over 72
// hours old").
//
// Each step can be repeated safely when its answer is lost on the way: sending the same join request or
// approval again gets the same answer, and the joiner can collect the approval again until it confirms
// that it has it. A different request or approval is still refused, so an invite works only once.

// Request and response bodies (docs/cloud-api.md).
type createInviteRequest struct {
	Token string `json:"token"`
}
type inviteCreated struct {
	ExpiresAt string `json:"expiresAt"`
}
type inviteStatusBody struct {
	State       string  `json:"state"`
	ExpiresAt   string  `json:"expiresAt"`
	JoinRequest *string `json:"joinRequest"`
}
type pendingBody struct {
	State string `json:"state"`
}

// invite is one row of the invites table.
type invite struct {
	creator     []byte
	state       string
	expiresAt   time.Time
	joinRequest []byte
	approval    []byte
	deliveredAt *time.Time // when the approval was first sent to the joiner
}

// liveInvite locks and returns the invite, or nil if it doesn't exist, has expired, or its approval was
// collected over an hour ago (the clean-up deletes those rows within the hour).
func (s *Server) liveInvite(ctx context.Context, tx pgx.Tx, tokenHash []byte) (*invite, error) {
	var inv invite
	err := tx.QueryRow(ctx, `
		SELECT creator_key_hash, state, expires_at, join_request, approval, delivered_at
		FROM invites WHERE token_hash = $1 FOR UPDATE`,
		tokenHash).Scan(&inv.creator, &inv.state, &inv.expiresAt, &inv.joinRequest, &inv.approval, &inv.deliveredAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if !inv.expiresAt.After(now) || inv.deliveredAt != nil && !inv.deliveredAt.Add(ApprovalPickupTime).After(now) {
		return nil, nil
	}
	return &inv, nil
}

// inviterInvite returns the invite if key is the one that created it: only the inviter's phone can see a
// join request or answer it (R11.2d).
func (s *Server) inviterInvite(ctx context.Context, tx pgx.Tx, tokenHash, key []byte) (*invite, error) {
	if _, err := s.requireAccount(ctx, tx, key); err != nil {
		return nil, err
	}
	inv, err := s.liveInvite(ctx, tx, tokenHash)
	if err != nil {
		return nil, err
	}
	if inv == nil {
		return nil, errGone()
	}
	if !bytes.Equal(inv.creator, key) {
		return nil, errForbidden("only the key that made this invite can manage it")
	}
	return inv, nil
}

// joinerToken rate-limits by the token (R11.8d), then returns its hash. For the joiner, who has no access
// key yet, the token is the credential (R11.8b).
func (s *Server) joinerToken(r *http.Request) ([]byte, error) {
	text := r.PathValue("token")
	if err := s.limiter.check("invite:" + encode(sum256([]byte(text)))); err != nil {
		return nil, err
	}
	token, ok := decode(text, 32)
	if !ok {
		return nil, errGone()
	}
	return sum256(token), nil
}

// inviterCall: the inviter's key (rate-limited first), then the token's hash.
func (s *Server) inviterCall(r *http.Request) (key, tokenHash []byte, err error) {
	if key, err = s.authenticate(r); err != nil {
		return nil, nil, err
	}
	token, ok := decode(r.PathValue("token"), 32)
	if !ok {
		return nil, nil, errGone()
	}
	return key, sum256(token), nil
}

// inviteBlob is what an answer holding a join request or approval may take, with its base64url and JSON forms
// (Server.hold).
const inviteBlob = 2 * MaxInviteBlobBytes

// invitePayer is whose share an invite's data uses: the inviter's, for the joiner's calls too. It answers 410
// unless the invite is live.
func (s *Server) invitePayer(ctx context.Context, tx pgx.Tx, tokenHash []byte) (*invite, payer, error) {
	inv, err := s.liveInvite(ctx, tx, tokenHash)
	if err != nil {
		return nil, payer{}, err
	}
	if inv == nil {
		return nil, payer{}, errGone()
	}
	by := payer{}
	err = tx.QueryRow(ctx, "SELECT account_id FROM access_keys WHERE key_hash = $1", inv.creator).Scan(&by.account)
	return inv, by, err
}

// receiveInviteBlob reads a join request or approval, once there is memory and room for it. The caller has
// checked that the invite can take it, so strangers can't make the server hold anything. Defer done.
func (s *Server) receiveInviteBlob(w http.ResponseWriter, r *http.Request, by payer) (body []byte, room *reservation, done func(), err error) {
	size, err := claimedSize(r, MaxInviteBlobBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	release, err := s.hold(w, r, by, size)
	if err != nil {
		return nil, nil, nil, err
	}
	room, err = s.reserveStorage(r.Context(), by, size)
	if err != nil {
		release()
		return nil, nil, nil, err
	}
	done = func() { room.close(); release() }
	if body, err = readBody(w, r, MaxInviteBlobBytes); err != nil {
		done()
		return nil, nil, nil, err
	}
	return body, room, done, nil
}

// createInvite opens an invite for 72 hours (R11.2b). Only the creating phone can see and answer its request.
func (s *Server) createInvite(w http.ResponseWriter, r *http.Request) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	var req createInviteRequest
	if err := readJSON(w, r, &req); err != nil {
		return err
	}
	token, ok := decode(req.Token, 32)
	if !ok {
		return errBadRequest("token must be 32 bytes, base64url")
	}
	expires := s.now().Add(InviteTTL)
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		c, err := s.requireAccount(ctx, tx, key)
		if err != nil {
			return err
		}
		n, err := exec(ctx, tx, `
			INSERT INTO invites (token_hash, creator_key_hash, state, expires_at) VALUES ($1, $2, 'open', $3)
			ON CONFLICT (token_hash) DO NOTHING`, sum256(token), key, expires)
		if err == nil && n == 0 {
			return errConflict("invite already exists")
		}
		if err != nil {
			return err
		}
		return atMost(ctx, tx, MaxInvites, "this account has too many open invites; cancel one first", `
			SELECT count(*) FROM invites i JOIN access_keys k ON k.key_hash = i.creator_key_hash WHERE k.account_id = $1`, c.account)
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, inviteCreated{expires.UTC().Format(time.RFC3339Nano)})
	return nil
}

// requestInvite: the joiner sends their encrypted join request (name and role, R11.2d). An invite takes one
// request only (R11.2b: it works once); sending the same request again gets 202 again.
func (s *Server) requestInvite(w http.ResponseWriter, r *http.Request) error {
	tokenHash, err := s.joinerToken(r)
	if err != nil {
		return err
	}
	var by payer
	if err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		_, by, err = s.invitePayer(r.Context(), tx, tokenHash)
		return err
	}); err != nil {
		return err
	}
	body, room, done, err := s.receiveInviteBlob(w, r, by)
	if err != nil {
		return err
	}
	defer done()
	if len(body) == 0 {
		return errBadRequest("empty join request")
	}
	stored := int64(0) // nothing, if it is a retry
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		inv, err := s.liveInvite(r.Context(), tx, tokenHash)
		if err != nil {
			return err
		}
		switch {
		case inv == nil:
			return errGone()
		case inv.state == "open":
			stored = int64(len(body))
			_, err = exec(r.Context(), tx, "UPDATE invites SET state = 'requested', join_request = $1 WHERE token_hash = $2", body, tokenHash)
			return err
		case inv.state == "requested" && bytes.Equal(inv.joinRequest, body):
			return nil // a retry of the request already stored
		default:
			return errGone() // someone else's request is in, or it has been answered
		}
	})
	if err != nil {
		return err
	}
	room.stored(stored)
	writeJSON(w, http.StatusAccepted, pendingBody{"requested"})
	return nil
}

// inviteResponse: the joiner waits for the inviter. 202 while waiting; 200 with the encrypted approval,
// as often as asked until the joiner confirms it (confirmResponse) or an hour has passed; 410 if it was
// declined, cancelled or has expired.
func (s *Server) inviteResponse(w http.ResponseWriter, r *http.Request) error {
	tokenHash, err := s.joinerToken(r)
	if err != nil {
		return err
	}
	// Most calls only learn that there is no answer yet.
	var by payer
	var state string
	if err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		inv, p, err := s.invitePayer(r.Context(), tx, tokenHash)
		if err == nil {
			by, state = p, inv.state
		}
		return err
	}); err != nil {
		return err
	}
	if state != "approved" {
		writeJSON(w, http.StatusAccepted, pendingBody{state})
		return nil
	}
	release, err := s.hold(w, r, by, inviteBlob)
	if err != nil {
		return err
	}
	defer release()
	var approval []byte
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		inv, err := s.liveInvite(r.Context(), tx, tokenHash)
		if err != nil {
			return err
		}
		if inv == nil {
			return errGone()
		}
		approval = inv.approval // an approved invite stays approved until it is gone
		if inv.deliveredAt != nil {
			return nil
		}
		_, err = exec(r.Context(), tx, "UPDATE invites SET delivered_at = $1 WHERE token_hash = $2", s.now(), tokenHash)
		return err
	})
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(approval)
	return nil
}

// confirmResponse: the joiner's phone has stored the approval, so the invite is used and is deleted
// (R11.9c). 409 before an approval; 410 if it is already gone, which a retry can take as done.
func (s *Server) confirmResponse(w http.ResponseWriter, r *http.Request) error {
	tokenHash, err := s.joinerToken(r)
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		inv, err := s.liveInvite(r.Context(), tx, tokenHash)
		if err != nil {
			return err
		}
		if inv == nil {
			return errGone()
		}
		if inv.state != "approved" {
			return errConflict("this invite has not been approved")
		}
		_, err = exec(r.Context(), tx, "DELETE FROM invites WHERE token_hash = $1", tokenHash)
		return err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// inviteStatus: the inviter checks whether someone has asked to join, and reads their encrypted request,
// to show the join request and the matching code (R11.2d).
func (s *Server) inviteStatus(w http.ResponseWriter, r *http.Request) error {
	key, tokenHash, err := s.inviterCall(r)
	if err != nil {
		return err
	}
	by, err := s.accountPayer(r, key)
	if err != nil {
		return err
	}
	release, err := s.hold(w, r, by, inviteBlob)
	if err != nil {
		return err
	}
	defer release()
	var inv *invite
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		inv, err = s.inviterInvite(r.Context(), tx, tokenHash, key)
		return err
	})
	if err != nil {
		return err
	}
	body := inviteStatusBody{State: inv.state, ExpiresAt: inv.expiresAt.UTC().Format(time.RFC3339Nano)}
	if inv.joinRequest != nil {
		jr := encode(inv.joinRequest)
		body.JoinRequest = &jr
	}
	writeJSON(w, http.StatusOK, body)
	return nil
}

// approveInvite stores the encrypted approval for the joiner: the group secret, the roster and the
// server's address (R11.2d, R11.6b, R11.11d). Nothing is shared with the joiner before this. Sending the
// same approval again gets 204 again.
func (s *Server) approveInvite(w http.ResponseWriter, r *http.Request) error {
	key, tokenHash, err := s.inviterCall(r)
	if err != nil {
		return err
	}
	var by payer
	if err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := s.inviterInvite(r.Context(), tx, tokenHash, key); err != nil {
			return err
		}
		_, by, err = s.invitePayer(r.Context(), tx, tokenHash)
		return err
	}); err != nil {
		return err
	}
	body, room, done, err := s.receiveInviteBlob(w, r, by)
	if err != nil {
		return err
	}
	defer done()
	if len(body) == 0 {
		return errBadRequest("empty approval")
	}
	stored := int64(0) // nothing, if it is a retry
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		inv, err := s.inviterInvite(r.Context(), tx, tokenHash, key)
		if err != nil {
			return err
		}
		switch {
		case inv.state == "requested":
			stored = int64(len(body))
			_, err = exec(r.Context(), tx, "UPDATE invites SET state = 'approved', approval = $1 WHERE token_hash = $2", body, tokenHash)
			return err
		case inv.state == "approved" && bytes.Equal(inv.approval, body):
			return nil // a retry of the approval already stored
		case inv.state == "approved":
			return errConflict("this invite has already been approved")
		default:
			return errConflict("nobody has asked to join with this invite yet")
		}
	})
	if err != nil {
		return err
	}
	room.stored(stored)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// endInvite declines a request (R11.2d: a declined request ends the invite) or cancels the invite
// (R11.2b). Either way it is deleted at once (R11.9c), and the joiner then gets 410.
func (s *Server) endInvite(w http.ResponseWriter, r *http.Request) error {
	key, tokenHash, err := s.inviterCall(r)
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := s.inviterInvite(r.Context(), tx, tokenHash, key); err != nil {
			return err
		}
		_, err := exec(r.Context(), tx, "DELETE FROM invites WHERE token_hash = $1", tokenHash)
		return err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
