// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Tests of the files people deploy the server with. The server relies on them for HTTPS, for the connecting address
// and for being reachable only through the proxy, so a change there can undo what the code does. They need no
// database.

// repoFile is a file of the repository without its comments, which may say anything.
func repoFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", path))
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`(?m)(^|\s)#.*$`).ReplaceAllString(string(b), "")
}

// composeService is one service's part of a Compose file: the lines under its name, up to the next name.
func composeService(t *testing.T, file, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?ms)^services:\n(.*?)^\S`).FindStringSubmatch(file + "\nend")
	if m == nil {
		t.Fatal("no services")
	}
	s := regexp.MustCompile(`(?ms)^  ` + name + `:\n(.*?)(?:^  \S|\z)`).FindStringSubmatch(m[1])
	if s == nil {
		t.Fatalf("no service %s", name)
	}
	return s[1]
}

func TestProxySettings(t *testing.T) {
	caddy := repoFile(t, "deploy/Caddyfile")
	if regexp.MustCompile(`(?m)^\s*(log|debug)\b`).MatchString(caddy) {
		t.Error("Caddy keeps a log, which would have every visitor's address (R11.9e)")
	}
	for what, want := range map[string]string{
		"the connecting address, not one a client claims":         `header_up X-Real-IP {remote_host}`,
		"no list of addresses a client could add to":              `header_up -X-Forwarded-For`,
		"browsers told to use HTTPS only":                         `Strict-Transport-Security "max-age=31536000"`,
		"no redirect from plain HTTP, which would hide a mistake": `auto_https disable_redirects`,
		"no way to change its settings over the network":          `admin off`,
		"a limit on request bodies":                               `max_size 40MB`,
	} {
		if !strings.Contains(caddy, want) {
			t.Errorf("deploy/Caddyfile lacks %q (%s)", want, what)
		}
	}
	if !regexp.MustCompile(`(?s)http:// \{\s*abort\s*\}`).MatchString(caddy) {
		t.Error("plain HTTP is answered")
	}
	// Taking the address from a header is safe only for the header the proxy always sets itself.
	header := regexp.MustCompile(`ROCKGEL_CLIENT_IP_HEADER: (\S+)`).FindStringSubmatch(repoFile(t, "docker-compose.yml"))
	if header == nil || !strings.Contains(caddy, "header_up "+header[1]+" {remote_host}") {
		t.Errorf("the server trusts %q, which Caddy doesn't set", header)
	}
}

func TestComposeSettings(t *testing.T) {
	file := repoFile(t, "docker-compose.yml")
	db, server, caddy := composeService(t, file, "db"), composeService(t, file, "server"), composeService(t, file, "caddy")
	for name, s := range map[string]string{"the database": db, "the server": server} {
		if regexp.MustCompile(`(?m)^    (ports|network_mode):`).MatchString(s) {
			t.Errorf("%s can be reached without the proxy", name)
		}
		if !strings.Contains(s, "networks: [internal]") {
			t.Errorf("%s isn't on the internal network alone", name)
		}
	}
	if !regexp.MustCompile(`(?m)^  internal:\n    internal: true$`).MatchString(regexp.MustCompile(`(?m)[ \t]+$`).ReplaceAllString(file, "")) {
		t.Error("the internal network reaches the internet")
	}
	if got := regexp.MustCompile(`"(\d+:\d+)"`).FindAllString(caddy, -1); strings.Join(got, " ") != `"80:80" "443:443"` {
		t.Errorf("the proxy publishes %v", got)
	}
	for _, bad := range []string{"privileged", "docker.sock", "cap_add", "pid: host", "network_mode: host"} {
		if strings.Contains(file, bad) {
			t.Errorf("docker-compose.yml has %s", bad)
		}
	}
	// No password is written down, and a missing one stops the start rather than leaving the database open.
	if !strings.Contains(db, "POSTGRES_PASSWORD: ${ROCKGEL_DB_PASSWORD:?") || strings.Contains(file, "POSTGRES_HOST_AUTH_METHOD") {
		t.Error("the database can start without a password")
	}
	for _, line := range strings.Split(file, "\n") {
		if regexp.MustCompile(`(?i)(password|secret|token):`).MatchString(line) && !strings.Contains(line, "${") {
			t.Errorf("a secret may be written in docker-compose.yml: %s", strings.TrimSpace(line))
		}
	}
	// The login pepper is on, and kept apart from the database.
	if !strings.Contains(server, "ROCKGEL_LOGIN_PEPPER_FILE: /secrets/login-pepper") || !strings.Contains(server, "server-secrets:/secrets") {
		t.Error("the login pepper is off")
	}
	if strings.Contains(db, "server-secrets") || strings.Contains(caddy, "server-secrets") {
		t.Error("the login pepper is shared with another service")
	}
	// Each container has a memory limit, so one can't take the whole machine.
	for name, s := range map[string]string{"db": db, "server": server, "caddy": caddy} {
		if !regexp.MustCompile(`(?m)^    mem_limit: \d`).MatchString(s) {
			t.Errorf("%s has no memory limit", name)
		}
	}
	// Tests lower the proof of work and raise the limits; a deployment mustn't.
	for _, setting := range []string{"ROCKGEL_POW_BITS", "PGPASSWORD"} {
		if strings.Contains(file, setting) {
			t.Errorf("docker-compose.yml sets %s", setting)
		}
	}
	if small := repoFile(t, "deploy/compose.1gb.yml"); regexp.MustCompile(`ports:|networks:|PEPPER|CLIENT_IP`).MatchString(small) {
		t.Error("the settings for a small server change more than sizes")
	}
}

func TestImageSettings(t *testing.T) {
	image := repoFile(t, "Dockerfile")
	last := image[strings.LastIndex(image, "\nFROM "):]
	if !strings.HasPrefix(last, "\nFROM scratch\n") {
		t.Error("the image holds more than the server")
	}
	if user := regexp.MustCompile(`(?m)^USER (\d+):(\d+)$`).FindStringSubmatch(last); user == nil || user[1] == "0" || user[2] == "0" {
		t.Errorf("the server runs as %q", user)
	}
	if regexp.MustCompile(`(?mi)^(ARG|ENV)\b.*(password|secret|pepper|token)`).MatchString(image) || strings.Contains(image, "COPY . ") {
		t.Error("the image may hold secrets")
	}
	// A pepper or .env made while trying the server out can't be committed or end up in an image by accident.
	ignored := repoFile(t, ".gitignore")
	if !regexp.MustCompile(`(?m)^/?\.env$`).MatchString(ignored) {
		t.Error(".env isn't ignored")
	}
}

// The limits are what the SRS and docs/cloud-api.md promise (R11.8d, R12), also with no settings at all. Raising one
// here must be meant.
func TestDefaultLimits(t *testing.T) {
	for _, name := range []string{"ROCKGEL_POW_BITS", "ROCKGEL_ACCOUNTS_PER_IP_HOUR", "ROCKGEL_INBOXES_PER_IP_HOUR", "ROCKGEL_SIGN_INS_PER_IP_MINUTE",
		"ROCKGEL_FAILED_SIGN_INS_PER_HOUR", "ROCKGEL_CLIENT_IP_HEADER", "ROCKGEL_MAX_ACCOUNT_MB", "ROCKGEL_BODY_MEMORY_MB"} {
		t.Setenv(name, "")
	}
	cfg := ConfigFromEnv()
	for what, got := range map[string][2]int{
		"requests a minute": {RequestsPerMinute, 60}, "proof-of-work bits": {cfg.PowBits, 22}, "accounts an hour": {cfg.AccountsPerIPHour, 5},
		"inboxes an hour": {cfg.InboxesPerIPHour, 30}, "sign-ins a minute": {cfg.SignInsPerIPMinute, 20}, "wrong passwords an hour": {cfg.FailedSignInsPerHour, 10},
		"MB an account": {cfg.MaxAccountMB, 256}, "MB of bodies": {cfg.BodyMemoryMB, 24}, "devices": {MaxDevices, 20}, "bytes of a pepper": {PepperBytes, 32},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %d, want %d", what, got[0], got[1])
		}
	}
	if cfg.ClientIPHeader != "" {
		t.Error("with no settings, a header a client can send is believed")
	}
	// A setting that is out of range or not a number can't switch a limit off.
	for _, bad := range []string{"0", "-1", "none", "1e9", "99999999999999999999"} {
		for _, name := range []string{"ROCKGEL_POW_BITS", "ROCKGEL_ACCOUNTS_PER_IP_HOUR", "ROCKGEL_INBOXES_PER_IP_HOUR", "ROCKGEL_SIGN_INS_PER_IP_MINUTE",
			"ROCKGEL_FAILED_SIGN_INS_PER_HOUR"} {
			t.Setenv(name, bad)
		}
		cfg := ConfigFromEnv()
		if cfg.PowBits < 8 || cfg.AccountsPerIPHour < 1 || cfg.AccountsPerIPHour > 1_000_000 || cfg.InboxesPerIPHour < 1 ||
			cfg.SignInsPerIPMinute < 1 || cfg.FailedSignInsPerHour < 1 {
			t.Errorf("%q gives %+v", bad, cfg)
		}
	}
}
