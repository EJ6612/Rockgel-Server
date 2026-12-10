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

// Server answers the Rockgel API.
type Server struct {
	pool      *pgxpool.Pool
	now       func() time.Time
	limiter   *RateLimiter
	transfers chan struct{} // one slot per backup allowed to move through memory at once
	sourceURL string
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
		sourceURL: cfg.SourceURL,
		log:       log,
	}
}

type handler func(w http.ResponseWriter, r *http.Request) error

// Handler routes every request of the API (docs/cloud-api.md).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, h handler) { mux.Handle(pattern, s.wrap(h)) }

	route("GET /{$}", s.root)
	route("GET /v1/info", s.info)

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
	route("GET /v1/invites/{token}", s.inviteStatus)
	route("POST /v1/invites/{token}/approve", s.approveInvite)
	route("POST /v1/invites/{token}/decline", s.declineInvite)
	route("DELETE /v1/invites/{token}", s.cancelInvite)

	return s.logRequests(mux)
}

// wrap turns a handler's error into its response.
func (s *Server) wrap(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("panic", "type", fmt.Sprintf("%T", p)) // the type only: values could quote data
				writeJSON(w, http.StatusInternalServerError, errorBody{"internal error"})
			}
		}()
		err := h(w, r)
		if err == nil {
			return
		}
		var ae *apiError
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &ae):
			writeJSON(w, ae.status, errorBody{ae.msg})
		case errors.As(err, &tooBig):
			writeJSON(w, http.StatusRequestEntityTooLarge, errorBody{"body too large"})
		case errors.Is(err, context.Canceled):
			// The client went away; nobody to answer.
		default:
			s.log.Error("request failed", "type", fmt.Sprintf("%T", err))
			writeJSON(w, http.StatusInternalServerError, errorBody{"internal error"})
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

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

// readBody reads the request body, refusing with 413 past limit bytes. When the client says how big the
// body is (the apps always do), it is read into a buffer of exactly that size.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.ContentLength > limit {
		return nil, errTooLarge()
	}
	if r.ContentLength >= 0 {
		buf := make([]byte, r.ContentLength)
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			return nil, errBadRequest("body shorter than Content-Length")
		}
		return buf, nil
	}
	return io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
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

// acquireTransfer waits for a backup slot. Backups are up to 32 MiB and pass through memory on their way
// to and from the database, so only a few move at once; extra requests wait rather than fail.
func (s *Server) acquireTransfer(ctx context.Context) (release func(), err error) {
	select {
	case s.transfers <- struct{}{}:
		return func() { <-s.transfers }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) timestamp() string { return s.now().UTC().Format(time.RFC3339Nano) }
