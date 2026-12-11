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
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// How long a request may take to arrive and to be answered. Without limits, a client that sends or
// reads very slowly would hold its connection (and for a backup, a transfer slot) for ever.
const (
	readTime     = time.Minute      // ordinary requests: their bodies are at most 4 MiB
	writeTime    = 2 * time.Minute  // ordinary answers
	transferTime = 15 * time.Minute // a 32 MiB backup over a slow phone connection (about 0.3 Mbit/s)
)

// Server answers the Rockgel API (SRS R11.8).
type Server struct {
	pool      *pgxpool.Pool
	now       func() time.Time
	limiter   *RateLimiter
	transfers chan struct{} // one slot per backup allowed to move at once (Config.MaxBackupTransfers)
	storage   storageGauge  // the cap on stored data (storage.go)
	sourceURL string
	joinPage  joinPage // the invite page (joinpage.go)
	log       *slog.Logger
}

// New makes a Server. now is the clock (tests pass their own); limiter may be nil for the default.
func New(pool *pgxpool.Pool, cfg Config, now func() time.Time, limiter *RateLimiter, log *slog.Logger) *Server {
	if limiter == nil {
		limiter = NewRateLimiter(RequestsPerMinute, now)
	}
	return &Server{
		pool:      pool,
		now:       now,
		limiter:   limiter,
		transfers: make(chan struct{}, max(cfg.MaxBackupTransfers, 1)),
		storage:   storageGauge{limit: int64(cfg.MaxStorageMB) << 20},
		sourceURL: cfg.SourceURL,
		joinPage:  newJoinPage(cfg.SourceURL),
		log:       log,
	}
}

type handler func(w http.ResponseWriter, r *http.Request) error

// Handler routes every request of the API (docs/cloud-api.md; SRS R11.8a) and the invite page (R11.8f). Backups use backup keys;
// mailboxes and invites use sync keys (R11.8b).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, h handler) { mux.Handle(pattern, s.wrap(h)) }

	route("GET /{$}", s.root)
	route("GET /v1/info", s.info)
	route("GET /join", s.join) // the page invite links open in a browser (R11.8f)

	route("POST /v1/backups", s.uploadBackup)
	route("GET /v1/backups", s.listBackups)
	route("GET /v1/backups/{id}", s.downloadBackup)
	route("DELETE /v1/backups/{id}", s.deleteBackup)
	route("DELETE /v1/backups", s.deleteAllBackups)

	route("PUT /v1/mailboxes/{mailbox}", s.createMailbox)
	route("DELETE /v1/mailboxes/{mailbox}", s.deleteMailbox)
	route("PUT /v1/mailboxes/{mailbox}/grants/{keyHash}", s.grant)
	route("DELETE /v1/mailboxes/{mailbox}/grants/{keyHash}", s.revoke)
	route("PUT /v1/mailboxes/{mailbox}/readers/{reader}", s.addReader)
	route("DELETE /v1/mailboxes/{mailbox}/readers/{reader}", s.removeReader)
	route("POST /v1/mailboxes/{mailbox}/messages", s.sendMessage)
	route("GET /v1/mailboxes/{mailbox}/messages", s.fetchMessages)
	route("POST /v1/mailboxes/{mailbox}/ack", s.ack)

	route("POST /v1/invites", s.createInvite)
	route("POST /v1/invites/{token}/request", s.requestInvite)
	route("GET /v1/invites/{token}/response", s.inviteResponse)
	route("DELETE /v1/invites/{token}/response", s.confirmResponse)
	route("GET /v1/invites/{token}", s.inviteStatus)
	route("POST /v1/invites/{token}/approve", s.approveInvite)
	route("POST /v1/invites/{token}/decline", s.endInvite)
	route("DELETE /v1/invites/{token}", s.endInvite)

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

// readBody reads the whole request body, refusing with 413 past limit bytes (R11.8d). Memory grows with
// what actually arrives, not with what the client claims it will send in Content-Length.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.ContentLength > limit {
		return nil, errTooLarge()
	}
	body, err := io.ReadAll(&bodyReader{r: http.MaxBytesReader(w, r.Body, limit)})
	if err != nil {
		return nil, err
	}
	return body, nil
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	body, err := readBody(w, r, maxJSONBytes)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return errBadRequest("malformed request")
	}
	return nil
}

// acquireTransfer waits for a backup slot, then gives the request longer to finish. Each backup in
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
