// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// How long a request may take to arrive and to be answered. Without limits, a client that sends or
// reads very slowly would hold its connection (and for a team cloud copy, a transfer slot) for ever.
const (
	readTime     = time.Minute      // ordinary requests: their bodies are at most 4 MiB
	writeTime    = 2 * time.Minute  // ordinary answers
	transferTime = 15 * time.Minute // a 32 MiB team cloud copy over a slow phone connection (about 0.3 Mbit/s)
)

// Server answers the Rockgel API (SRS R11.8).
type Server struct {
	pool      *pgxpool.Pool
	now       func() time.Time
	limiter   *RateLimiter
	transfers chan struct{} // one slot per team cloud copy allowed to move at once (Config.MaxBackupTransfers)
	memory    *memoryBudget // for large bodies (memory.go)

	// The limits on stored data (storage.go).
	storage, guestStorage storageGauge
	accountStorage        accountGauges
	storageWarning        struct {
		mu sync.Mutex
		at time.Time
	}

	sourceURL string
	joinPage  joinPage // the invite page (joinpage.go)
	portal    *portal  // the web portal (portal.go)
	log       *slog.Logger

	// Accounts (accounts.go). pepper keys the stored login and recovery key hashes (pepper.go); nil for none.
	pepper     []byte
	ipHeader   string
	powBits    int
	challenges challenges
	ipAccounts *RateLimiter // new accounts per IP address an hour
	ipInboxes  *RateLimiter // new viewers' inboxes per IP address an hour
	ipSignIns  *RateLimiter // sign-in attempts and challenges per IP address a minute

	// Wrong passwords and recovery codes an hour (checkSignIn, checkProof).
	passwordFails *RateLimiter // per username and IP address
	usernameFails *RateLimiter // per username, from all addresses together
	recoveryFails *RateLimiter // per username and IP address
	confirmFails  *RateLimiter // per signed-in device or web portal session
}

// New makes a Server. now is the clock (tests pass their own); limiter may be nil for the default.
func New(pool *pgxpool.Pool, cfg Config, now func() time.Time, limiter *RateLimiter, log *slog.Logger) *Server {
	if limiter == nil {
		limiter = NewRateLimiter(RequestsPerMinute, now)
	}
	or := func(v, fallback int) int {
		if v > 0 {
			return v
		}
		return fallback
	}
	if len(cfg.AppLinks) == 0 {
		cfg.AppLinks = DefaultAppLinks
	}
	fails := or(cfg.FailedSignInsPerHour, FailedSignInsPerHour)
	return &Server{
		pool:      pool,
		now:       now,
		limiter:   limiter,
		transfers: make(chan struct{}, max(cfg.MaxBackupTransfers, 1)),
		memory:    newMemoryBudget(int64(or(cfg.BodyMemoryMB, DefaultBodyMemoryMB)) << 20),
		sourceURL: cfg.SourceURL,
		joinPage:  newJoinPage(cfg.SourceURL, cfg.AppLinks),
		portal:    newPortal(cfg, log),
		log:       log,

		storage:      storageGauge{limit: int64(cfg.MaxStorageMB) << 20, whenFull: storageRemeasure},
		guestStorage: storageGauge{limit: guestLimit(int64(cfg.MaxStorageMB) << 20), whenFull: storageRemeasure},
		accountStorage: accountGauges{limit: int64(or(cfg.MaxAccountMB, DefaultAccountMB)) << 20,
			open: map[string]*storageGauge{}},

		pepper:     cfg.LoginPepper,
		ipHeader:   cfg.ClientIPHeader,
		powBits:    or(cfg.PowBits, DefaultPowBits),
		ipAccounts: newLimiter(or(cfg.AccountsPerIPHour, AccountsPerIPHour), time.Hour, now, "too many new accounts from this address; try again later"),
		ipInboxes:  newLimiter(or(cfg.InboxesPerIPHour, InboxesPerIPHour), time.Hour, now, "too many new inboxes from this address; try again later"),
		ipSignIns:  newLimiter(or(cfg.SignInsPerIPMinute, SignInsPerIPMinute), time.Minute, now, "too many sign-ins from this address; try again in a minute"),

		passwordFails: newLimiter(fails, time.Hour, now, "too many failed sign-ins for this username from this address; try again later, or use the recovery code"),
		usernameFails: newLimiter(fails*failedSignInsTotal, time.Hour, now, "too many failed sign-ins for this username; try again later, or use the recovery code"),
		recoveryFails: newLimiter(fails, time.Hour, now, "too many wrong recovery codes for this username from this address; try again later"),
		confirmFails:  newLimiter(fails, time.Hour, now, "too many wrong passwords on this device; try again later"),
	}
}

type handler func(w http.ResponseWriter, r *http.Request) error

// Handler routes every request of the API (docs/cloud-api.md; SRS R11.8a, R12), the invite page (R11.8f)
// and the web portal (R12.8).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, h handler) { mux.Handle(pattern, s.wrap(h)) }

	route("GET /{$}", s.root)
	route("GET /v2/info", s.info)
	route("GET /join", s.join) // the page invite links open in a browser (R11.8f)

	route("GET /v2/accounts/challenge", s.challenge)
	route("POST /v2/accounts", s.createAccount)
	route("POST /v2/sessions", s.signIn)
	route("GET /v2/sessions/{approval}", s.waitForApproval)
	route("DELETE /v2/sessions/self", s.signOutSelf)

	route("GET /v2/account", s.getAccount)
	route("DELETE /v2/account", s.deleteAccountCall)
	route("GET /v2/account/keyring", s.getKeyring)
	route("PUT /v2/account/keyring", s.putKeyring)
	route("PUT /v2/account/password", s.putPassword)
	route("PUT /v2/account/recovery", s.putRecovery)
	route("PUT /v2/account/settings", s.putSettings)
	route("PUT /v2/account/devices/self", s.renameSelf)
	route("DELETE /v2/account/devices/{id}", s.signOutDevice)
	route("GET /v2/account/approvals", s.listApprovals)
	route("POST /v2/account/approvals/{id}", s.answerApproval)

	route("PUT /v2/mailboxes/{mailbox}", s.createMailbox)
	route("DELETE /v2/mailboxes/{mailbox}", s.deleteMailbox)
	route("GET /v2/mailboxes/{mailbox}/members", s.members)
	route("PUT /v2/mailboxes/{mailbox}/grants/accounts/{accountId}", s.grant)
	route("DELETE /v2/mailboxes/{mailbox}/grants/accounts/{accountId}", s.revoke)
	route("PUT /v2/mailboxes/{mailbox}/grants/keys/{keyHash}", s.grant)
	route("DELETE /v2/mailboxes/{mailbox}/grants/keys/{keyHash}", s.revoke)
	route("PUT /v2/mailboxes/{mailbox}/readers/{reader}", s.addReader)
	route("DELETE /v2/mailboxes/{mailbox}/readers/{reader}", s.removeReader)
	route("POST /v2/mailboxes/{mailbox}/messages", s.sendMessage)
	route("GET /v2/mailboxes/{mailbox}/messages", s.fetchMessages)
	route("POST /v2/mailboxes/{mailbox}/ack", s.ack)
	route("GET /v2/mailboxes/{mailbox}/cloud", s.getCloud)
	route("PUT /v2/mailboxes/{mailbox}/cloud", s.putCloud)
	route("GET /v2/mailboxes/{mailbox}/cloud/backups", s.listCloudBackups)
	route("GET /v2/mailboxes/{mailbox}/cloud/backups/{id}", s.getCloudBackup)
	route("POST /v2/mailboxes/{mailbox}/cloud/restore", s.restoreCloud)
	route("POST /v2/mailboxes/{mailbox}/cloud/move", s.moveCloud)

	route("POST /v2/invites", s.createInvite)
	route("POST /v2/invites/{token}/request", s.requestInvite)
	route("GET /v2/invites/{token}/response", s.inviteResponse)
	route("DELETE /v2/invites/{token}/response", s.confirmResponse)
	route("GET /v2/invites/{token}", s.inviteStatus)
	route("POST /v2/invites/{token}/approve", s.approveInvite)
	route("POST /v2/invites/{token}/decline", s.endInvite)
	route("DELETE /v2/invites/{token}", s.endInvite)

	s.portalRoutes(route)

	return s.logRequests(mux)
}

// wrap sets the request's time limits and turns a handler's error into its response. Errors are logged
// by type only, never by message, because a message could quote request data (R11.9e).
func (s *Server) wrap(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler { // net/http's own way to drop a connection: let it through
					panic(p)
				}
				s.log.Error("panic", "type", fmt.Sprintf("%T", p))
				writeJSON(w, http.StatusInternalServerError, errorBody{"internal error"})
			}
		}()
		setDeadlines(w, readTime, writeTime)
		err := h(w, r)
		if err == nil {
			return
		}
		var ae *apiError
		var tooBig *http.MaxBytesError
		var cut *bodyError
		switch {
		case errors.As(err, &ae):
			writeJSON(w, ae.status, errorBody{ae.msg})
		case errors.As(err, &tooBig):
			writeJSON(w, http.StatusRequestEntityTooLarge, errorBody{"body too large"})
		case errors.Is(err, context.Canceled), errors.As(err, &cut):
			// The client went away or stopped sending; it will not read an answer, but try anyway.
			writeJSON(w, http.StatusBadRequest, errorBody{"request body was cut short"})
		default:
			s.log.Error("request failed", "type", fmt.Sprintf("%T", err))
			writeJSON(w, http.StatusInternalServerError, errorBody{"internal error"})
		}
	})
}

// setDeadlines limits how long the rest of the request may take to arrive and its answer to be sent.
func setDeadlines(w http.ResponseWriter, read, write time.Duration) {
	rc := http.NewResponseController(w)
	now := time.Now()
	_ = rc.SetReadDeadline(now.Add(read)) // errors only mean the connection type can't do it (tests)
	_ = rc.SetWriteDeadline(now.Add(write))
}

// statusRecorder remembers the status for the request log.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the real connection (for setDeadlines).
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// logRequests logs method, path shape and status only: no IP addresses, no request contents, no ids or
// tokens (R11.9e). Long path segments (ids, tokens) become `*`.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		segs := strings.Split(r.URL.Path, "/")
		for i, seg := range segs {
			if len(seg) >= 16 {
				segs[i] = "*"
			}
		}
		s.log.Info("request", "method", r.Method, "path", strings.Join(segs, "/"), "status", rec.status)
	})
}

type errorBody struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// bodyError marks a failure to read the request body (the client stopped sending or ran out of time),
// as opposed to a failure on the server's side.
type bodyError struct{ err error }

func (e *bodyError) Error() string { return "reading the request body: " + e.err.Error() }
func (e *bodyError) Unwrap() error { return e.err }

// bodyReader passes reads through, keeping any read error as a *bodyError.
type bodyReader struct {
	r   io.Reader
	err error
}

func (b *bodyReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && err != io.EOF {
		b.err = &bodyError{err}
		return n, b.err
	}
	return n, err
}

// readBody reads the whole request body, refusing with 413 past limit bytes (R11.8d). Memory for a small body
// grows with what actually arrives, not with what the client claims it will send in Content-Length; for a
// large one the memory has been set aside already (Server.hold), and is taken once rather than by growing.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.ContentLength > limit {
		return nil, errTooLarge()
	}
	in := &bodyReader{r: http.MaxBytesReader(w, r.Body, limit)}
	if r.ContentLength > maxJSONBytes {
		body := make([]byte, r.ContentLength)
		if _, err := io.ReadFull(in, body); err != nil {
			return nil, &bodyError{err}
		}
		return body, nil
	}
	body, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	return body, nil
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	return readJSONLimit(w, r, v, maxJSONBytes)
}

// readJSONLimit is readJSON for bodies up to limit bytes, such as one holding a keyring.
func readJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	body, err := readBody(w, r, limit)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return errBadRequest("malformed request")
	}
	return nil
}

// acquireTransfer waits for a transfer slot, then gives the request longer to finish. Each team cloud copy in
// flight holds a database connection and a chunk buffer, so only a few move at once (Config); extra
// requests wait rather than fail.
func (s *Server) acquireTransfer(w http.ResponseWriter, r *http.Request) (release func(), err error) {
	select {
	case s.transfers <- struct{}{}:
		setDeadlines(w, transferTime, transferTime)
		return func() { <-s.transfers }, nil
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
}

func (s *Server) timestamp() string { return s.now().UTC().Format(time.RFC3339Nano) }
