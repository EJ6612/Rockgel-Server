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
	Invites, Messages, Mailboxes, Keys, Accounts, SignIns, Approvals, PortalSessions, CloudBackups int64
}

func (c CleanupReport) String() string {
	return fmt.Sprintf("removed %d invites, %d messages, %d mailboxes (with their team clouds), %d device keys, %d accounts, "+
		"%d sign-ins, %d approvals, %d web portal sessions, %d old team cloud backups",
		c.Invites, c.Messages, c.Mailboxes, c.Keys, c.Accounts, c.SignIns, c.Approvals, c.PortalSessions, c.CloudBackups)
}

// monthsAgo is the start of the UTC day n months before now.
func monthsAgo(now time.Time, n int) time.Time {
	y, m, d := now.UTC().AddDate(0, -n, 0).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// Cleanup deletes data past its limit (R11.9, R12). It runs every hour inside the server, and on demand with
// `rockgel-server cleanup [-now <RFC 3339 time>]` so testers can move the clock forward (T-R11b step 9,
// T-R12 step 24).
func Cleanup(ctx context.Context, pool *pgxpool.Pool, now time.Time) (CleanupReport, error) {
	var rep CleanupReport
	idleCutoff := monthsAgo(now, IdleMonths)
	accountCutoff := monthsAgo(now, AccountIdleMonths)
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		run := func(n *int64, sql string, args ...any) {
			if err != nil {
				return
			}
			var c int64
			c, err = exec(ctx, tx, sql, args...)
			*n += c
		}
		// R11.9c: invites live 72 hours at most, and an approval an hour after it was first collected
		// (confirmed, declined and cancelled ones are deleted at once).
		run(&rep.Invites, "DELETE FROM invites WHERE expires_at <= $1 OR delivered_at <= $2", now, now.Add(-ApprovalPickupTime))
		// R11.9b: messages live 30 days at most (acknowledged ones are deleted at once).
		run(&rep.Messages, "DELETE FROM messages WHERE created_at < $1", now.Add(-MessageTTL))
		// R12: sign-in history 30 days; approvals 10 minutes; portal sessions 30 minutes idle or 12 hours.
		run(&rep.SignIns, "DELETE FROM sign_ins WHERE at < $1", now.Add(-SignInHistory))
		run(&rep.Approvals, "DELETE FROM approvals WHERE expires_at <= $1", now)
		run(&rep.PortalSessions, "DELETE FROM portal_sessions WHERE last_used_at <= $1 OR created_at <= $2",
			now.Add(-PortalIdle), now.Add(-PortalMaxAge))
		if err != nil {
			return err
		}
		// Accounts unused for 12 months, with everything that belongs to them (as if deleted by their owner).
		rows, err := tx.Query(ctx, "SELECT id FROM accounts WHERE last_used_on < $1", accountCutoff)
		if err != nil {
			return err
		}
		idle, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return err
		}
		s := &Server{now: func() time.Time { return now }}
		for _, id := range idle {
			if err := s.deleteAccount(ctx, tx, id); err != nil {
				return err
			}
		}
		rep.Accounts = int64(len(idle))
		// R11.9d: devices and viewer keys not used for 6 months, with their readers.
		devices, err := s.deleteDevices(ctx, tx, "last_used_on < $1", idleCutoff)
		if err != nil {
			return err
		}
		rep.Keys += devices
		// Viewer keys unused for 6 months. An inbox send key is used only when a new group secret is sent,
		// which may not happen for months: it stays while its inbox does, and goes with it (forgetOrphanKeys).
		run(&rep.Keys, `
			DELETE FROM access_keys k WHERE k.last_used_on < $1
			  AND NOT EXISTS (SELECT 1 FROM mailbox_grants g WHERE g.key_hash = k.key_hash AND g.role = 'sender')`,
			idleCutoff)
		// R11.9d: mailboxes not used for 6 months.
		run(&rep.Mailboxes, "DELETE FROM mailboxes WHERE last_used_on < $1", idleCutoff)
		if err != nil {
			return err
		}
		orphans, err := forgetOrphanKeys(ctx, tx)
		rep.Keys += orphans
		if err != nil {
			return err
		}
		// R11.7e: the team cloud backups of finished days, for clouds not updated since; the 3 newest are kept.
		var trimmed int64
		trimmed, err = backUpAll(ctx, tx, monthsAgo(now, 0)) // the start of today, UTC
		rep.CloudBackups += trimmed
		if err != nil {
			return err
		}
		// Readers deleted above (with their keys) may have been all that kept some messages.
		var pruned int64
		pruned, err = exec(ctx, tx, `
			DELETE FROM messages m
			WHERE m.seq <= (SELECT min(acked_seq) FROM mailbox_readers r WHERE r.mailbox_id = m.mailbox_id)`)
		rep.Messages += pruned
		return err
	})
	return rep, err
}
