// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The invite page needs no database, so these tests run without one.
func getJoinPage(t *testing.T) (*http.Response, string) {
	t.Helper()
	s := New(nil, Config{SourceURL: "https://example.org/source"}, time.Now, nil, slog.New(slog.DiscardHandler))
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	res, err := http.Get(ts.URL + "/join")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

func TestJoinPageIsServed(t *testing.T) {
	res, body := getJoinPage(t)
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type %q", ct)
	}
	want := []string{"Open in Rockgel", "https://example.org/source"}
	for _, l := range DefaultAppLinks {
		want = append(want, l.URL)
	}
	for _, want := range want {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Error("no Referrer-Policy: no-referrer")
	}
}

// R11.8f: the page loads nothing from any host and sends nothing back, and only its own inline script and
// style may run.
func TestJoinPageLoadsAndSendsNothing(t *testing.T) {
	res, body := getJoinPage(t)
	csp := res.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "img-src data:;", "connect-src 'none'", "form-action 'none'", "base-uri 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	// The one link is the icon, which is in the page itself, so nothing is fetched.
	icon := `<link rel="icon" href="data:image/svg+xml,`
	if strings.Count(body, "<link") != 1 || !strings.Contains(body, icon) {
		t.Error("the page should have exactly one link: its icon, as a data: URL")
	}
	body = strings.Replace(body, icon, "", 1)
	for _, bad := range []string{" src=", "<link", "@import", "url(", "<form", "<iframe", "<img", "fetch(", "XMLHttpRequest", "sendBeacon"} {
		if strings.Contains(body, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	// The CSP's hashes match the inline script and style exactly, so a browser runs them.
	for tag, directive := range map[string]string{"script": "script-src", "style": "style-src"} {
		m := regexp.MustCompile(`(?s)<`+tag+`>(.*?)</`+tag+`>`).FindAllStringSubmatch(body, -1)
		if len(m) != 1 {
			t.Fatalf("%d <%s> elements, want 1", len(m), tag)
		}
		if want := directive + " '" + cspHash(m[0][1]) + "'"; !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
}
