// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

const backupFormatHeader = "Rockgel-Backup-Format"

type backupInfo struct {
	ID            string `json:"id"`
	CreatedAt     string `json:"createdAt"`
	SizeBytes     int    `json:"sizeBytes"`
	FormatVersion int    `json:"formatVersion"`
}

type backupList struct {
	Backups []backupInfo `json:"backups"`
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40 // version 4
	b[8] = b[8]&0x3f | 0x80 // variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func backupID(r *http.Request) (string, error) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		return "", errNotFound("no such backup")
	}
	return id, nil
}

// chunkBytes is how much of a backup is in memory at once while it streams to or from the database.
const chunkBytes = 256 << 10

// uploadBackup stores an encrypted backup (R11.7). The first upload with a new key registers it (no
// accounts: R11.7f). Only the newest five per key are kept (R11.9a). The body streams into a large object
// in chunks, inside one transaction: an oversized, empty or interrupted upload leaves nothing behind.
func (s *Server) uploadBackup(w http.ResponseWriter, r *http.Request) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	format, err := strconv.Atoi(r.Header.Get(backupFormatHeader))
	if err != nil || format < 1 || format > 1_000_000 {
		return errBadRequest("missing " + backupFormatHeader + " header")
	}
	if r.ContentLength > MaxBackupBytes { // refuse at once, without waiting for a transfer slot
		return errTooLarge()
	}
	release, err := s.acquireTransfer(r.Context())
	if err != nil {
		return err
	}
	defer release()
	info := backupInfo{ID: newUUID(), CreatedAt: s.timestamp(), FormatVersion: format}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		if err := s.registerKey(ctx, tx, key, kindBackup); err != nil {
			return err
		}
		los := tx.LargeObjects()
		oid, err := los.Create(ctx, 0)
		if err != nil {
			return err
		}
		obj, err := los.Open(ctx, oid, pgx.LargeObjectModeWrite)
		if err != nil {
			return err
		}
		n, err := io.CopyBuffer(obj, io.LimitReader(r.Body, MaxBackupBytes+1), make([]byte, chunkBytes))
		if err != nil {
			return err
		}
		if n > MaxBackupBytes {
			return errTooLarge()
		}
		if n == 0 {
			return errBadRequest("empty backup")
		}
		if err := obj.Close(); err != nil {
			return err
		}
		info.SizeBytes = int(n)
		if _, err := exec(ctx, tx,
			"INSERT INTO backups (id, key_hash, created_at, size_bytes, format_version, data_oid) VALUES ($1, $2, $3, $4, $5, $6)",
			info.ID, key, s.now(), n, format, oid); err != nil {
			return err
		}
		_, err = exec(ctx, tx, `
			DELETE FROM backups WHERE key_hash = $1 AND id NOT IN (
				SELECT id FROM backups WHERE key_hash = $1 ORDER BY seq DESC LIMIT $2)`,
			key, BackupsKept)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, info)
	return nil
}

// listBackups lists this key's backups, newest first. A key the server doesn't know gets 401, so with a
// wrong recovery code the app shows no backups (R11.7c).
func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	list := backupList{Backups: []backupInfo{}}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.requireKey(r.Context(), tx, key, kindBackup); err != nil {
			return err
		}
		rows, err := tx.Query(r.Context(),
			"SELECT id::text, created_at, size_bytes, format_version FROM backups WHERE key_hash = $1 ORDER BY seq DESC", key)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b backupInfo
			var created time.Time
			if err := rows.Scan(&b.ID, &created, &b.SizeBytes, &b.FormatVersion); err != nil {
				return err
			}
			b.CreatedAt = created.UTC().Format(time.RFC3339Nano)
			list.Backups = append(list.Backups, b)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, list)
	return nil
}

// downloadBackup streams the backup from the database in chunks.
func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	id, err := backupID(r)
	if err != nil {
		return err
	}
	release, err := s.acquireTransfer(r.Context())
	if err != nil {
		return err
	}
	defer release()
	return s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		if err := s.requireKey(ctx, tx, key, kindBackup); err != nil {
			return err
		}
		var oid uint32
		var size, format int
		err := tx.QueryRow(ctx, "SELECT data_oid, size_bytes, format_version FROM backups WHERE key_hash = $1 AND id = $2",
			key, id).Scan(&oid, &size, &format)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound("no such backup")
		}
		if err != nil {
			return err
		}
		los := tx.LargeObjects()
		obj, err := los.Open(ctx, oid, pgx.LargeObjectModeRead)
		if err != nil {
			return err
		}
		w.Header().Set(backupFormatHeader, strconv.Itoa(format))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.WriteHeader(http.StatusOK)
		// Headers are sent; from here a failure can only cut the response short, which the client notices
		// by the length, so the error is not answered again.
		_, _ = io.CopyBuffer(w, obj, make([]byte, chunkBytes))
		return nil
	})
}

func (s *Server) deleteBackup(w http.ResponseWriter, r *http.Request) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	id, err := backupID(r)
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.requireKey(r.Context(), tx, key, kindBackup); err != nil {
			return err
		}
		n, err := exec(r.Context(), tx, "DELETE FROM backups WHERE key_hash = $1 AND id = $2", key, id)
		if err == nil && n == 0 {
			return errNotFound("no such backup")
		}
		return err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// deleteAllBackups is "Delete all my cloud backups" (R11.7d). The key stays known, so a later list is empty.
func (s *Server) deleteAllBackups(w http.ResponseWriter, r *http.Request) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		if err := s.requireKey(r.Context(), tx, key, kindBackup); err != nil {
			return err
		}
		_, err := exec(r.Context(), tx, "DELETE FROM backups WHERE key_hash = $1", key)
		return err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
