// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// The numbered scripts in migrations/, applied in order, each once.
var migrations = []struct {
	version int
	file    string
}{
	{1, "V1__init.sql"},
	{2, "V2__writer_role.sql"},
	{3, "V3__backups_as_large_objects.sql"},
	{4, "V4__invite_delivery.sql"},
	{5, "V5__accounts.sql"},
	{6, "V6__login_pepper.sql"},
	{7, "V7__team_cloud.sql"},
	{8, "V8__mailbox_creator.sql"},
}

// Connect opens a connection pool to PostgreSQL.
func Connect(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("database URL: %w", err)
	}
	if cfg.DatabaseUser != "" {
		pc.ConnConfig.User = cfg.DatabaseUser
	}
	if cfg.DatabasePassword != "" {
		pc.ConnConfig.Password = cfg.DatabasePassword
	}
	if cfg.DBPoolSize > 0 {
		pc.MaxConns = int32(cfg.DBPoolSize)
	}
	return pgxpool.NewWithConfig(ctx, pc)
}

// Migrate applies the migrations that have not run yet, at start-up. The schema holds only what R11.8c and
// R12 allow: hashed keys, encrypted data, usernames, devices and a 30-day sign-in history; no real names,
// email addresses, passwords or planning data.
// Migrations already released are never edited; a change is always a new numbered script.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7426345)"); err != nil { // one migrator at a time
			return err
		}
		if _, err := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT version FROM schema_version")
		if err != nil {
			return err
		}
		applied, err := pgx.CollectRows(rows, pgx.RowTo[int32])
		if err != nil {
			return err
		}
		done := map[int]bool{}
		for _, v := range applied {
			done[int(v)] = true
		}
		for _, m := range migrations {
			if done[m.version] {
				continue
			}
			sql, err := migrationFS.ReadFile("migrations/" + m.file)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil { // no arguments: simple protocol, many statements
				return fmt.Errorf("migration %s: %w", m.file, err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO schema_version (version) VALUES ($1)", m.version); err != nil {
				return err
			}
		}
		return nil
	})
}

// inTx runs fn in one transaction. Returning an error, including an *apiError, rolls it back.
//
// If another request ended something fn relies on while it ran, such as the caller's key or the mailbox, or the two
// were waiting for each other, fn runs again from the start. Its own checks then answer as they would a moment later:
// 401 for a device that was signed out, 404 for a mailbox that was deleted. So fn must be able to run twice. One that
// reads the request's body or writes the answer's can't: that takes inTxOnce.
func (s *Server) inTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	for run := 1; ; run++ {
		err := s.inTxOnce(ctx, fn)
		if run == maxRuns || !overtaken(err) {
			return err
		}
	}
}

// inTxOnce is inTx for an fn that can't run again.
func (s *Server) inTxOnce(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, fn)
}

const maxRuns = 3 // a second is nearly always enough: it starts after the other request's change

// overtaken says whether err means that another request's change got in first: a row that fn's new row refers to has
// gone (foreign_key_violation), or PostgreSQL ended one of two transactions waiting for each other (deadlock_detected).
func overtaken(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "23503" || pg.Code == "40P01")
}

// exec runs a statement and returns how many rows it changed.
func exec(ctx context.Context, tx pgx.Tx, sql string, args ...any) (int64, error) {
	tag, err := tx.Exec(ctx, sql, args...)
	return tag.RowsAffected(), err
}
