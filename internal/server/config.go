// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config holds the settings, all from environment variables so Docker Compose can set them.
type Config struct {
	DatabaseURL      string // e.g. postgres://db:5432/rockgel?sslmode=disable
	DatabaseUser     string
	DatabasePassword string
	Addr             string // where to listen, e.g. :8080
	// Database connections. 10 suits a 2 GB server; the 1 GB settings use 4.
	DBPoolSize int
	// Team cloud copies (current or backups) uploaded or downloaded at the same time; more wait their turn.
	MaxBackupTransfers int
	// The most data (team clouds, messages, invites) to store, in MB; past it, new data gets 507. Set it
	// well below the free disk space (storage.go). 0 means no cap.
	MaxStorageMB int
	// The most data one account may store, in MB (storage.go). 0 means the default.
	MaxAccountMB int
	// Memory for large request and answer bodies at once, in MB (memory.go). 0 means the default.
	BodyMemoryMB int
	// AGPL-3.0 section 13: users of the server over a network must be offered its source.
	// If you run a modified copy for other people, point this at your modified source.
	SourceURL string

	// The request header holding the connecting device's IP address, set by the HTTPS proxy in front
	// (X-Real-IP with deploy/Caddyfile). Empty means the address of the TCP connection itself. The address
	// is used only for the sign-in history and the limits by IP address (R12.4d, R12.2c), never logged.
	ClientIPHeader string
	// The proof-of-work difficulty for creating an account, in leading zero bits (docs/cloud-api.md).
	PowBits int
	// Limits by IP address and username (docs/cloud-api.md, Limits), from ROCKGEL_ACCOUNTS_PER_IP_HOUR,
	// ROCKGEL_INBOXES_PER_IP_HOUR, ROCKGEL_SIGN_INS_PER_IP_MINUTE and ROCKGEL_FAILED_SIGN_INS_PER_HOUR. 0 means
	// the default.
	AccountsPerIPHour    int
	InboxesPerIPHour     int
	SignInsPerIPMinute   int
	FailedSignInsPerHour int
	// The file holding the login pepper (pepper.go), made with a new random pepper if it doesn't exist; from
	// ROCKGEL_LOGIN_PEPPER_FILE. Empty means none. Keep it, and back it up, apart from the database: the
	// stored login hashes can't be checked without it. LoginPepper is the pepper read from it at start-up.
	LoginPepperFile string
	LoginPepper     []byte

	// The server's privacy policy and terms of use, as Markdown files; empty for the ones built in
	// (docs/privacy-server.md, docs/terms-of-use.md). Whoever runs a modified server sets their own.
	PrivacyFile string
	TermsFile   string
	// Where to get the app, shown on the invite page and the web portal.
	AppLinks []AppLink
}

// AppLink is one place to get the app, such as an app store.
type AppLink struct{ Name, URL string }

// DefaultAppLinks are used until ROCKGEL_APP_LINKS names the app's store pages.
var DefaultAppLinks = []AppLink{
	{"Rockgel for Android (GitHub releases)", "https://github.com/EJ6612/ProjectRockgel/releases/latest"},
	{"Rockgel for iPhone", "https://github.com/EJ6612/Project-iRockgel"},
}

// ParseAppLinks reads "Name=https://...;Name=https://..." (for example "App Store=...;Google Play=...;
// F-Droid=..."). Entries that aren't a name and an https address are skipped; none at all gives the defaults.
func ParseAppLinks(text string) []AppLink {
	var links []AppLink
	for _, part := range strings.Split(text, ";") {
		name, addr, ok := strings.Cut(part, "=")
		name, addr = strings.TrimSpace(name), strings.TrimSpace(addr)
		u, err := url.Parse(addr)
		if !ok || name == "" || err != nil || u.Scheme != "https" || u.Host == "" {
			continue
		}
		links = append(links, AppLink{name, addr})
	}
	if len(links) == 0 {
		return DefaultAppLinks
	}
	return links
}

// ConfigFromEnv reads the ROCKGEL_* environment variables.
func ConfigFromEnv() Config {
	return Config{
		DatabaseURL:          env("ROCKGEL_DATABASE_URL", "postgres://localhost:5432/rockgel?sslmode=disable"),
		DatabaseUser:         env("ROCKGEL_DATABASE_USER", "rockgel"),
		DatabasePassword:     env("ROCKGEL_DATABASE_PASSWORD", ""),
		Addr:                 env("ROCKGEL_ADDR", ":8080"),
		DBPoolSize:           envInt("ROCKGEL_DB_POOL_SIZE", 10, 2, 50),
		MaxBackupTransfers:   envInt("ROCKGEL_MAX_BACKUP_TRANSFERS", 4, 1, 32),
		MaxStorageMB:         envInt("ROCKGEL_MAX_STORAGE_MB", 0, 0, 100_000_000),
		MaxAccountMB:         envInt("ROCKGEL_MAX_ACCOUNT_MB", DefaultAccountMB, 64, 100_000_000),
		BodyMemoryMB:         envInt("ROCKGEL_BODY_MEMORY_MB", DefaultBodyMemoryMB, 2*maxHold>>20, 100_000),
		SourceURL:            env("ROCKGEL_SOURCE_URL", "https://github.com/ej6612/rockgel-server"),
		ClientIPHeader:       env("ROCKGEL_CLIENT_IP_HEADER", ""),
		PowBits:              envInt("ROCKGEL_POW_BITS", DefaultPowBits, 8, 30),
		AccountsPerIPHour:    envInt("ROCKGEL_ACCOUNTS_PER_IP_HOUR", AccountsPerIPHour, 1, 1_000_000),
		InboxesPerIPHour:     envInt("ROCKGEL_INBOXES_PER_IP_HOUR", InboxesPerIPHour, 1, 1_000_000),
		SignInsPerIPMinute:   envInt("ROCKGEL_SIGN_INS_PER_IP_MINUTE", SignInsPerIPMinute, 1, 1_000_000),
		FailedSignInsPerHour: envInt("ROCKGEL_FAILED_SIGN_INS_PER_HOUR", FailedSignInsPerHour, 1, 1_000_000),
		LoginPepperFile:      env("ROCKGEL_LOGIN_PEPPER_FILE", ""),
		PrivacyFile:          env("ROCKGEL_PRIVACY_FILE", ""),
		TermsFile:            env("ROCKGEL_TERMS_FILE", ""),
		AppLinks:             ParseAppLinks(os.Getenv("ROCKGEL_APP_LINKS")),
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
