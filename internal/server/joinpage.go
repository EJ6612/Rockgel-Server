// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"html/template"
	"net/http"
)

// The invite page (SRS R11.8f, R11.2c). An invite link is https://<server>/join#v1.<S>: a person without
// the app who opens it in a browser gets this page, which hands the invite to Rockgel or says where to get
// it. Browsers never send what follows the "#" to a server, so the invite's secret S stays on the phone
// (R11.6d); the page's script reads it there. The page is the same for every invite, loads nothing from
// any host, and its Content-Security-Policy forbids it to send anything (connect-src and form-action
// 'none'). No universal links or App Links are used, so nothing here is checked by Apple or Google.

// Where to get the apps (SRS R15.1, R15.2).
const (
	androidURL = "https://github.com/EJ6612/ProjectRockgel/releases/latest"
	iosURL     = "https://github.com/EJ6612/Project-iRockgel"
)

//go:embed joinpage/join.html joinpage/join.css joinpage/join.js
var joinFiles embed.FS

// joinPage is the rendered page and its Content-Security-Policy, made once by newJoinPage.
type joinPage struct {
	body []byte
	csp  string
}

func newJoinPage(sourceURL string) joinPage {
	read := func(name string) string {
		b, err := joinFiles.ReadFile("joinpage/" + name)
		if err != nil {
			panic(err) // embedded at build time
		}
		return string(b)
	}
	style, script := read("join.css"), read("join.js")
	page := template.Must(template.New("join").Parse(read("join.html")))
	var out bytes.Buffer
	err := page.Execute(&out, map[string]any{
		// Inserted exactly as they are, so the hashes below match what the browser sees.
		"Style":      template.CSS(style),
		"Script":     template.JS(script),
		"AndroidURL": androidURL,
		"IOSURL":     iosURL,
		"SourceURL":  sourceURL,
	})
	if err != nil {
		panic(err)
	}
	csp := "default-src 'none'; script-src '" + cspHash(script) + "'; style-src '" + cspHash(style) +
		"'; connect-src 'none'; img-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
	return joinPage{body: out.Bytes(), csp: csp}
}

// cspHash is a CSP source for an inline script or style with exactly this text.
func cspHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256-" + base64.StdEncoding.EncodeToString(h[:])
}

// join serves the invite page. The request's path is logged as /join like any other (logRequests);
// the secret is never part of it.
func (s *Server) join(w http.ResponseWriter, r *http.Request) error {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", s.joinPage.csp)
	h.Set("Referrer-Policy", "no-referrer") // links on the page never pass on its address
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(s.joinPage.body)
	return nil
}
