// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CleanupReport says how much the clean-up removed.
type CleanupReport struct {
	Invites, Messages, Mailboxes, Keys int64
}

func (c CleanupReport) String() string {
	return fmt.Sprintf("removed %d invites, %d messages, %d mailboxes, %d access keys (with their backups)",
		c.Invites, c.Messages, c.Mailboxes, c.Keys)
}

// Cleanup deletes data past its limit (R11.9). It runs every hour inside the server, and on demand with
// `rockgel-server cleanup [-now <RFC 3339 time>]` so testers can move the clock forward (T-R11b step 9).
func Cleanup(ctx context.Context, pool *pgxpool.Pool, now time.Time) (CleanupReport, error) {
	var rep CleanupReport
	y, m, d := now.UTC().AddDate(0, -IdleMonths, 0).Date()
	idleCutoff := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		// R11.9c: invites live 72 hours at most, and an approval an hour after it was first collected
		// (confirmed, declined and cancelled ones are deleted at once).
		if rep.Invites, err = exec(ctx, tx, "DELETE FROM invites WHERE expires_at <= $1 OR delivered_at <= $2",
			now, now.Add(-ApprovalPickupTime)); err != nil {
			return err
		}
		// R11.9b: messages live 30 days at most (acknowledged ones are deleted at once).
		if rep.Messages, err = exec(ctx, tx, "DELETE FROM messages WHERE created_at < $1", now.Add(-MessageTTL)); err != nil {
			return err
		}
		// R11.9d: mailboxes not used for 6 months.
		if rep.Mailboxes, err = exec(ctx, tx, "DELETE FROM mailboxes WHERE last_used_on < $1", idleCutoff); err != nil {
			return err
		}
		// R11.9d: keys not used for 6 months, which takes their backups with them.
		if rep.Keys, err = exec(ctx, tx, "DELETE FROM access_keys WHERE last_used_on < $1", idleCutoff); err != nil {
			return err
		}
		orphans, err := forgetOrphanSyncKeys(ctx, tx)
		rep.Keys += orphans
		return err
	})
	return rep, err
}
