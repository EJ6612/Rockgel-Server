// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// The team cloud (SRS R11.7; docs/cloud-api.md, Team cloud). Each group mailbox can hold one encrypted copy
// of its team's plan, which partners' and the coordinator's devices keep up to date and every member except
// vendors can read, so nobody uploads or downloads a backup by hand. It is encrypted with a key from the
// group secret, which the server never has. The server keeps the copy as it stood at the end of each UTC day
// on which it changed, the 3 newest, sharing the stored bytes rather than copying them; only partners can
// restore one (R11.7f).

const (
	cloudVersionHeader = "Rockgel-Cloud-Version" // the version of the copy sent
	cloudBaseHeader    = "Rockgel-Cloud-Base"    // the version an update was made from, 0 for the first
	cloudEpochHeader   = "Rockgel-Cloud-Epoch"   // the group epoch the copy is encrypted for
	restoreFromHeader  = "Rockgel-Restore-From"  // the backup a restore comes from
)

// chunkBytes is how much of a copy is in memory at once while it streams to or from the database.
const chunkBytes = 256 << 10

// The coordinator keeps the team cloud up to date with the partners; viewers only read it (R11.7b).
var canUpdateCloud = []string{roleOwner, roleWriter}

type cloudSaved struct {
	Version   int64 `json:"version"`
	SizeBytes int64 `json:"sizeBytes"`
}
type cloudBackupInfo struct {
	ID        string `json:"id"`
	Day       string `json:"day"`
	Version   int64  `json:"version"`
	Epoch     int64  `json:"epoch"`
	SizeBytes int64  `json:"sizeBytes"`
}
type cloudBackupList struct {
	Backups []cloudBackupInfo `json:"backups"`
}
type moveRequest struct {
	From string `json:"from"`
}

// Backup ids are random UUIDs, so they say nothing about the team or the time.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func errNoBackup() error { return errNotFound("no such backup") }

// cloudAccess checks, as authorize does, that key may use mailbox with one of the allowed roles, and marks
// the mailbox used today. Only a group mailbox has a team cloud: another kind gets 409.
func (s *Server) cloudAccess(ctx context.Context, tx pgx.Tx, r *http.Request, mailbox, key []byte, allowed []string) (*access, error) {
	a, err := s.authorize(ctx, tx, r, mailbox, key, allowed)
	if err != nil {
		return nil, err
	}
	if a.kind != mailboxGroup {
		return nil, errConflict("only a group mailbox has a team cloud")
	}
	return a, nil
}

// recheckCloud repeats cloudAccess's checks in the transaction that moves the data, without marking
// anything used: the first check ran in a short transaction of its own, so that no row stays locked for the
// minutes a transfer can take. With lock, the mailbox can't be deleted until the transaction ends.
func recheckCloud(ctx context.Context, tx pgx.Tx, mailbox, key []byte, allowed []string, lock bool) error {
	q := "SELECT kind FROM mailboxes WHERE id = $1"
	if lock {
		q += " FOR KEY SHARE"
	}
	var kind string
	if err := tx.QueryRow(ctx, q, mailbox).Scan(&kind); errors.Is(err, pgx.ErrNoRows) {
		return errNotFound("no such mailbox")
	} else if err != nil {
		return err
	}
	c := &caller{keyHash: key}
	if err := tx.QueryRow(ctx, "SELECT account_id FROM access_keys WHERE key_hash = $1", key).Scan(&c.account); errors.Is(err, pgx.ErrNoRows) {
		return errUnauthorized() // signed out while the data was on its way
	} else if err != nil {
		return err
	}
	role, err := roleOf(ctx, tx, mailbox, c)
	if err != nil {
		return err
	}
	if role == "" {
		return errForbidden("this key may not use this mailbox")
	}
	for _, r := range allowed {
		if r == role {
			if kind != mailboxGroup {
				return errConflict("only a group mailbox has a team cloud")
			}
			return nil
		}
	}
	return errForbidden("this key may not do that on this mailbox")
}

// lockCloud makes changes to one mailbox's team cloud and backups take turns until the transaction ends.
// Without it, a backup made from the current copy could point at data that a concurrent update had just
// replaced and deleted.
func lockCloud(ctx context.Context, tx pgx.Tx, mailbox []byte) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7426346, hashtext(encode($1::bytea, 'hex')))", mailbox)
	return err
}

// backUpDay makes the backup of each finished day: if the current copy of mailbox (or, with mailbox nil, of
// every team cloud) was last changed before today, that copy is how the cloud stood at the end of its day
// (R11.7e). The backup shares its data with the copy. Days with no change make no backup. Then only the 3
// newest backups of each team cloud are kept (R11.9a); their data goes once nothing uses it (migration V7).
// It returns how many backups it deleted.
func backUpDay(ctx context.Context, tx pgx.Tx, mailbox []byte, today time.Time) (int64, error) {
	if _, err := exec(ctx, tx, `
		INSERT INTO team_cloud_backups (id, mailbox_id, day, version, epoch, size_bytes, data_oid)
		SELECT gen_random_uuid(), c.mailbox_id, (c.updated_at AT TIME ZONE 'UTC')::date, c.version, c.epoch,
		       c.size_bytes, c.data_oid
		FROM team_clouds c
		WHERE (c.updated_at AT TIME ZONE 'UTC')::date < $1::date AND ($2::bytea IS NULL OR c.mailbox_id = $2)
		ON CONFLICT (mailbox_id, day) DO NOTHING`, today, mailbox); err != nil {
		return 0, err
	}
	return trimBackups(ctx, tx, mailbox)
}

// trimBackups keeps the 3 newest backups of mailbox's team cloud, or of every one with mailbox nil.
func trimBackups(ctx context.Context, tx pgx.Tx, mailbox []byte) (int64, error) {
	return exec(ctx, tx, `
		DELETE FROM team_cloud_backups WHERE id IN (
			SELECT id FROM (
				SELECT id, row_number() OVER (PARTITION BY mailbox_id ORDER BY day DESC) AS n
				FROM team_cloud_backups WHERE $1::bytea IS NULL OR mailbox_id = $1) ranked
			WHERE n > $2)`, mailbox, CloudBackupsKept)
}

// backUpAll is the clean-up's part: the backups of finished days for every team cloud that has one due,
// each taken under its lock, in a fixed order so that two transactions never wait for each other.
func backUpAll(ctx context.Context, tx pgx.Tx, today time.Time) (int64, error) {
	rows, err := tx.Query(ctx, `
		SELECT c.mailbox_id FROM team_clouds c
		WHERE (c.updated_at AT TIME ZONE 'UTC')::date < $1::date AND NOT EXISTS (
			SELECT 1 FROM team_cloud_backups b
			WHERE b.mailbox_id = c.mailbox_id AND b.day = (c.updated_at AT TIME ZONE 'UTC')::date)
		ORDER BY c.mailbox_id`, today)
	if err != nil {
		return 0, err
	}
	due, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return 0, err
	}
	var trimmed int64
	for _, m := range due {
		if err := lockCloud(ctx, tx, m); err != nil {
			return trimmed, err
		}
		n, err := backUpDay(ctx, tx, m, today)
		trimmed += n
		if err != nil {
			return trimmed, err
		}
	}
	return trimmed, nil
}

// getCloud sends the current copy (R11.7c): GET /v2/mailboxes/{mailbox}/cloud.
func (s *Server) getCloud(w http.ResponseWriter, r *http.Request) error {
	return s.sendCloudData(w, r, canRead, func(ctx context.Context, tx pgx.Tx, mailbox []byte) (*storedCopy, error) {
		var c storedCopy
		err := tx.QueryRow(ctx, "SELECT data_oid, version, epoch, size_bytes FROM team_clouds WHERE mailbox_id = $1", mailbox).
			Scan(&c.oid, &c.version, &c.epoch, &c.size)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errNotFound("no team cloud yet")
		}
		return &c, err
	})
}

// getCloudBackup sends one backup (R11.7f): GET /v2/mailboxes/{mailbox}/cloud/backups/{id}.
func (s *Server) getCloudBackup(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		return errNoBackup()
	}
	return s.sendCloudData(w, r, canRead, func(ctx context.Context, tx pgx.Tx, mailbox []byte) (*storedCopy, error) {
		var c storedCopy
		err := tx.QueryRow(ctx, "SELECT data_oid, version, epoch, size_bytes FROM team_cloud_backups WHERE mailbox_id = $1 AND id = $2",
			mailbox, id).Scan(&c.oid, &c.version, &c.epoch, &c.size)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errNoBackup()
		}
		return &c, err
	})
}

// storedCopy is the current copy or a backup, as stored.
type storedCopy struct {
	oid                  uint32
	version, epoch, size int64
}

// sendCloudData checks access, waits for a transfer slot, and streams the copy find picks from the database
// in chunks. A large object opened for reading keeps the snapshot it was opened in, so an update or clean-up
// meanwhile can't cut the answer short.
func (s *Server) sendCloudData(w http.ResponseWriter, r *http.Request, allowed []string,
	find func(ctx context.Context, tx pgx.Tx, mailbox []byte) (*storedCopy, error)) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	if err := s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		_, err := s.cloudAccess(ctx, tx, r, mailbox, key, allowed)
		return err
	}); err != nil {
		return err
	}
	release, err := s.acquireTransfer(w, r)
	if err != nil {
		return err
	}
	defer release()
	return s.inTxOnce(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		if err := recheckCloud(ctx, tx, mailbox, key, allowed, false); err != nil {
			return err
		}
		c, err := find(ctx, tx, mailbox)
		if err != nil {
			return err
		}
		los := tx.LargeObjects()
		obj, err := los.Open(ctx, c.oid, pgx.LargeObjectModeRead)
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(c.size, 10))
		w.Header().Set(cloudVersionHeader, strconv.FormatInt(c.version, 10))
		w.Header().Set(cloudEpochHeader, strconv.FormatInt(c.epoch, 10))
		w.WriteHeader(http.StatusOK)
		// The status is sent, so a failure from here can't be answered. Panicking with ErrAbortHandler makes
		// net/http drop the connection, and the device sees a cut-off download rather than a short one.
		if _, err := io.CopyBuffer(w, obj, make([]byte, chunkBytes)); err != nil {
			panic(http.ErrAbortHandler)
		}
		return nil
	})
}

// putCloud stores a new copy (R11.7b): PUT /v2/mailboxes/{mailbox}/cloud.
func (s *Server) putCloud(w http.ResponseWriter, r *http.Request) error {
	return s.saveCloud(w, r, false)
}

// restoreCloud stores a backup a partner's device opened and encrypted again for the current epoch as the
// next version (R11.7f): POST /v2/mailboxes/{mailbox}/cloud/restore. Only partners may.
func (s *Server) restoreCloud(w http.ResponseWriter, r *http.Request) error {
	return s.saveCloud(w, r, true)
}

// cloudHeader reads a whole-number header between min and max.
func cloudHeader(r *http.Request, name string, min, max int64) (int64, error) {
	n, err := strconv.ParseInt(r.Header.Get(name), 10, 64)
	if err != nil || n < min || n > max {
		return 0, errBadRequest("missing or malformed " + name + " header")
	}
	return n, nil
}

// checkBase answers 409 unless base is the current version (0 when there is no copy yet), which it returns.
func checkBase(ctx context.Context, tx pgx.Tx, mailbox []byte, base int64) (int64, error) {
	var current int64
	err := tx.QueryRow(ctx, "SELECT version FROM team_clouds WHERE mailbox_id = $1", mailbox).Scan(&current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, err
	}
	if current != base {
		return 0, errConflict("the team cloud has changed: read it, merge, and try again")
	}
	return current, nil
}

// backupExists answers 404 unless mailbox's team cloud has backup id.
func backupExists(ctx context.Context, tx pgx.Tx, mailbox []byte, id string) error {
	var ok bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM team_cloud_backups WHERE mailbox_id = $1 AND id = $2)",
		mailbox, id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errNoBackup()
	}
	return nil
}

// saveCloud is an update or a restore. The quick checks run first, in a short transaction, so a device that
// would be refused learns so before sending up to 32 MiB. The body then streams into a large object, and
// only once it has all arrived are access and the version checked again and the copy replaced, under the
// cloud's lock: an interrupted or refused upload changes nothing. Before the copy is replaced, a copy last
// changed on an earlier day becomes that day's backup.
func (s *Server) saveCloud(w http.ResponseWriter, r *http.Request, restore bool) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	base, err := cloudHeader(r, cloudBaseHeader, 0, math.MaxInt64-1)
	if err != nil {
		return err
	}
	epoch, err := cloudHeader(r, cloudEpochHeader, 1, math.MaxUint32) // 4 bytes in the copy's format
	if err != nil {
		return err
	}
	allowed, from := canUpdateCloud, ""
	if restore {
		allowed, from = ownerOnly, r.Header.Get(restoreFromHeader)
		if !uuidPattern.MatchString(from) {
			return errNoBackup()
		}
	}
	claimed, err := claimedSize(r, MaxCloudBytes) // refuses at once, without waiting for a transfer slot
	if err != nil {
		return err
	}
	check := func(ctx context.Context, tx pgx.Tx) (int64, error) {
		if restore {
			if err := backupExists(ctx, tx, mailbox, from); err != nil {
				return 0, err
			}
		}
		return checkBase(ctx, tx, mailbox, base)
	}
	var acc *access
	if err := s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if acc, err = s.cloudAccess(ctx, tx, r, mailbox, key, allowed); err != nil {
			return err
		}
		_, err := check(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	release, err := s.acquireTransfer(w, r)
	if err != nil {
		return err
	}
	defer release()
	// Only once it is this request's turn, so requests that wait don't set aside room others could use.
	room, err := s.reserveStorage(r.Context(), acc.pays, claimed)
	if err != nil {
		return err
	}
	defer room.close()
	saved := cloudSaved{}
	err = s.inTxOnce(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		oid, size, err := receiveLargeObject(ctx, tx, r.Body, MaxCloudBytes)
		if err != nil {
			return err
		}
		if err := recheckCloud(ctx, tx, mailbox, key, allowed, true); err != nil {
			return err
		}
		if err := lockCloud(ctx, tx, mailbox); err != nil {
			return err
		}
		current, err := check(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := backUpDay(ctx, tx, mailbox, s.today()); err != nil {
			return err
		}
		saved.SizeBytes = size
		if current == 0 {
			saved.Version = 1
			_, err = exec(ctx, tx, `
				INSERT INTO team_clouds (mailbox_id, version, epoch, size_bytes, data_oid, updated_at)
				VALUES ($1, 1, $2, $3, $4, $5)`, mailbox, epoch, size, oid, s.now())
			return err
		}
		return tx.QueryRow(ctx, `
			UPDATE team_clouds SET version = version + 1, epoch = $2, size_bytes = $3, data_oid = $4, updated_at = $5
			WHERE mailbox_id = $1 RETURNING version`, mailbox, epoch, size, oid, s.now()).Scan(&saved.Version)
	})
	if err != nil {
		return err
	}
	room.stored(saved.SizeBytes)
	room.replaces = true
	writeJSON(w, http.StatusOK, saved)
	return nil
}

// receiveLargeObject streams the request body into a new large object in chunks, refusing an empty body
// (400) or one over limit (413). Failing undoes the transaction, and with it the object.
func receiveLargeObject(ctx context.Context, tx pgx.Tx, body io.Reader, limit int64) (uint32, int64, error) {
	los := tx.LargeObjects()
	oid, err := los.Create(ctx, 0)
	if err != nil {
		return 0, 0, err
	}
	obj, err := los.Open(ctx, oid, pgx.LargeObjectModeWrite)
	if err != nil {
		return 0, 0, err
	}
	in := &bodyReader{r: io.LimitReader(body, limit+1)}
	n, err := io.CopyBuffer(obj, in, make([]byte, chunkBytes))
	if in.err != nil {
		return 0, 0, in.err // the device stopped sending: 400
	}
	if err != nil {
		return 0, 0, err
	}
	if n > limit {
		return 0, 0, errTooLarge()
	}
	if n == 0 {
		return 0, 0, errBadRequest("empty body")
	}
	return oid, n, obj.Close()
}

// listCloudBackups lists the backups, newest first (R11.7f): GET /v2/mailboxes/{mailbox}/cloud/backups.
func (s *Server) listCloudBackups(w http.ResponseWriter, r *http.Request) error {
	list := cloudBackupList{Backups: []cloudBackupInfo{}}
	err := s.mailboxCall(r, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if _, err := s.cloudAccess(ctx, tx, r, mailbox, key, canRead); err != nil {
			return err
		}
		var err error
		list.Backups, err = cloudBackups(ctx, tx, mailbox)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, list)
	return nil
}

// cloudBackups are mailbox's team cloud backups, newest first.
func cloudBackups(ctx context.Context, tx pgx.Tx, mailbox []byte) ([]cloudBackupInfo, error) {
	rows, err := tx.Query(ctx, `
		SELECT id::text, day, version, epoch, size_bytes FROM team_cloud_backups
		WHERE mailbox_id = $1 ORDER BY day DESC`, mailbox)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []cloudBackupInfo{}
	for rows.Next() {
		var b cloudBackupInfo
		var day time.Time
		if err := rows.Scan(&b.ID, &day, &b.Version, &b.Epoch, &b.SizeBytes); err != nil {
			return nil, err
		}
		b.Day = day.Format(time.DateOnly)
		out = append(out, b)
	}
	return out, rows.Err()
}

// moveCloud keeps the backups when the group moves to a new group mailbox, after its secret is replaced
// (R11.6f, R11.7d): POST /v2/mailboxes/{mailbox}/cloud/move with the old mailbox in the body. The caller's
// account must own both. The old copy's last finished day is backed up first; where both have a backup of
// one day, the new mailbox's is kept; then the 3 newest are. The current copy isn't moved: the device uploads
// it again, encrypted for the new epoch.
func (s *Server) moveCloud(w http.ResponseWriter, r *http.Request) error {
	key, mailbox, err := s.mailboxKey(r)
	if err != nil {
		return err
	}
	var req moveRequest
	if err := readJSON(w, r, &req); err != nil {
		return err
	}
	from, ok := decode(req.From, 32)
	if !ok {
		return errBadRequest("from must be a mailbox id, 32 bytes base64url")
	}
	if bytes.Equal(from, mailbox) {
		return errBadRequest("from must be another mailbox")
	}
	check := func(ctx context.Context, tx pgx.Tx) (to, old *access, err error) {
		if to, err = s.cloudAccess(ctx, tx, r, mailbox, key, ownerOnly); err == nil {
			old, err = s.cloudAccess(ctx, tx, r, from, key, ownerOnly)
		}
		return to, old, err
	}
	// If another account made the old mailbox, the backups now count toward the new one's: room for them first.
	var pays payer
	var size int64
	if err := s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		to, old, err := check(ctx, tx)
		if err != nil || to.pays.key() == old.pays.key() {
			return err
		}
		pays = to.pays
		return tx.QueryRow(ctx, `
			SELECT coalesce(sum(size_bytes), 0) FROM (
				SELECT data_oid, size_bytes FROM team_clouds WHERE mailbox_id = $1
				UNION SELECT data_oid, size_bytes FROM team_cloud_backups WHERE mailbox_id = $1) d`, from).Scan(&size)
	}); err != nil {
		return err
	}
	if size > 0 {
		room, err := s.reserveShare(r.Context(), pays, size)
		if err != nil {
			return err
		}
		room.replaces = true // measured again once moved
		defer room.close()
	}
	return noContent(w, s.mailboxTx(r, key, mailbox, func(ctx context.Context, tx pgx.Tx, key, mailbox []byte) error {
		if _, _, err := check(ctx, tx); err != nil {
			return err
		}
		first, second := mailbox, from
		if bytes.Compare(first, second) > 0 {
			first, second = second, first
		}
		if err := lockCloud(ctx, tx, first); err != nil {
			return err
		}
		if err := lockCloud(ctx, tx, second); err != nil {
			return err
		}
		if _, err := backUpDay(ctx, tx, from, s.today()); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, `
			DELETE FROM team_cloud_backups o WHERE o.mailbox_id = $1 AND EXISTS (
				SELECT 1 FROM team_cloud_backups n WHERE n.mailbox_id = $2 AND n.day = o.day)`, from, mailbox); err != nil {
			return err
		}
		if _, err := exec(ctx, tx, "UPDATE team_cloud_backups SET mailbox_id = $2 WHERE mailbox_id = $1", from, mailbox); err != nil {
			return err
		}
		_, err := trimBackups(ctx, tx, mailbox)
		return err
	}))
}
