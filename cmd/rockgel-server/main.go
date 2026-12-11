// SPDX-License-Identifier: AGPL-3.0-or-later

// Command rockgel-server runs the Rockgel server.
//
//	rockgel-server            start the server (migrates the database first)
//	rockgel-server migrate    only migrate the database
//	rockgel-server cleanup [-now 2028-01-01T00:00:00Z]
//	                          run the clean-up once, optionally as if it were another time
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/ej6612/rockgel-server/internal/server"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log, os.Args[1:]); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

const usage = "usage: rockgel-server [serve | migrate | cleanup [-now <RFC 3339 time>]]"

func run(log *slog.Logger, args []string) error {
	// Read the command line before touching the database, so a mistake costs nothing.
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	now := time.Now()
	switch cmd {
	case "serve", "migrate":
		if len(args) > 0 {
			return errors.New(usage)
		}
	case "cleanup":
		fs := flag.NewFlagSet("cleanup", flag.ContinueOnError)
		nowText := fs.String("now", "", "run as if it were this time (RFC 3339), e.g. 2028-01-01T00:00:00Z")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *nowText != "" {
			t, err := time.Parse(time.RFC3339, *nowText)
			if err != nil {
				return fmt.Errorf("-now: %w", err)
			}
			now = t
		}
	default:
		return errors.New(usage)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := server.ConfigFromEnv()
	pool, err := server.Connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := server.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("migrating the database: %w", err)
	}

	switch cmd {
	case "migrate":
		fmt.Println("Database is up to date.")
		return nil
	case "cleanup": // T-R11b step 9: run the clean-up as if the clock had moved on
		rep, err := server.Cleanup(ctx, pool, now)
		if err != nil {
			return err
		}
		fmt.Printf("Clean-up as of %s: %s\n", now.UTC().Format(time.RFC3339), rep)
		return nil
	default:
		return serve(ctx, log, cfg, pool)
	}
}

// serve answers the API until SIGINT or SIGTERM (as sent by `docker compose stop`), then finishes the
// requests in progress, for up to 30 seconds, before returning.
func serve(ctx context.Context, log *slog.Logger, cfg server.Config, pool *pgxpool.Pool) error {
	srv := server.New(pool, cfg, time.Now, nil, log)
	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// net/http's own error messages can include the connecting address; drop them (R11.9e).
		ErrorLog: slog.NewLogLogger(discardHandler{}, slog.LevelError),
	}

	go func() { // hourly clean-up (R11.9)
		for {
			if rep, err := server.Cleanup(ctx, pool, time.Now()); err != nil {
				if ctx.Err() != nil {
					return // shutting down
				}
				log.Warn("clean-up failed", "type", fmt.Sprintf("%T", err))
			} else {
				log.Info("clean-up", "result", rep.String())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()

	memLimit := "none"
	if l := debug.SetMemoryLimit(-1); l != math.MaxInt64 {
		memLimit = fmt.Sprintf("%d MiB", l>>20)
	}
	log.Info("Rockgel server listening", "version", server.Version, "addr", cfg.Addr,
		"memoryLimit", memLimit, "dbConnections", cfg.DBPoolSize, "backupTransfers", cfg.MaxBackupTransfers)
	if err := httpServer.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped // ListenAndServe returns as soon as shutdown starts; wait for the requests in progress
	return nil
}

// discardHandler drops every log record.
type discardHandler struct{}

func (discardHandler) Enabled(context.Context, slog.Level) bool  { return false }
func (discardHandler) Handle(context.Context, slog.Record) error { return nil }
func (d discardHandler) WithAttrs([]slog.Attr) slog.Handler      { return d }
func (d discardHandler) WithGroup(string) slog.Handler           { return d }
