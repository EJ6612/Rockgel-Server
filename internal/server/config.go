// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"os"
	"strconv"
)

// Config holds the settings, all from environment variables so Docker Compose can set them.
type Config struct {
	DatabaseURL      string // e.g. postgres://db:5432/rockgel?sslmode=disable
	DatabaseUser     string
	DatabasePassword string
	Addr             string // where to listen, e.g. :8080
	// Database connections. 10 suits a 2 GB server; the 1 GB settings use 4.
	DBPoolSize int
	// Backups uploaded or downloaded at the same time; more wait their turn.
	MaxBackupTransfers int
	// The most data (backups, messages, invites) to store, in MB; past it, new data gets 507. Set it
	// well below the free disk space (storage.go). 0 means no cap.
	MaxStorageMB int
	// AGPL-3.0 section 13: users of the server over a network must be offered its source.
	// If you run a modified copy for other people, point this at your modified source.
	SourceURL string
}

// ConfigFromEnv reads the ROCKGEL_* environment variables.
func ConfigFromEnv() Config {
	return Config{
		DatabaseURL:        env("ROCKGEL_DATABASE_URL", "postgres://localhost:5432/rockgel?sslmode=disable"),
		DatabaseUser:       env("ROCKGEL_DATABASE_USER", "rockgel"),
		DatabasePassword:   env("ROCKGEL_DATABASE_PASSWORD", ""),
		Addr:               env("ROCKGEL_ADDR", ":8080"),
		DBPoolSize:         envInt("ROCKGEL_DB_POOL_SIZE", 10, 2, 50),
		MaxBackupTransfers: envInt("ROCKGEL_MAX_BACKUP_TRANSFERS", 4, 1, 32),
		MaxStorageMB:       envInt("ROCKGEL_MAX_STORAGE_MB", 0, 0, 100_000_000),
		SourceURL:          env("ROCKGEL_SOURCE_URL", "https://github.com/ej6612/rockgel-server"),
	}
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func envInt(name string, fallback, lo, hi int) int {
	v, err := strconv.Atoi(os.Getenv(name))
	if err != nil {
		return fallback
	}
	return min(max(v, lo), hi)
}
